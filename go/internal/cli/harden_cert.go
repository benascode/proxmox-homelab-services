package cli

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Proxmox certificate files. pveproxy prefers the custom certificate
// (pveproxy-ssl.pem) when it exists.
const (
	pveRootCAKey    = "/etc/pve/priv/pve-root-ca.key"
	pveNodeCert     = "/etc/pve/local/pve-ssl.pem"
	pveNodeKey      = "/etc/pve/local/pve-ssl.key"
	pveCustomCert   = "/etc/pve/local/pveproxy-ssl.pem"
	apiCertDays     = 730
	apiCertRenew    = 30 * 24 * time.Hour
	pveproxyRestart = 5 * time.Second
	labRootCAHost   = "/usr/local/share/ca-certificates/homelab-root-ca.crt"
	labRootCACache  = ".cache/pvelab/homelab-root-ca.pem" // in the runner user's home
)

// runnerUsers are the accounts the runner container may use (GitHub,
// GitLab).
var runnerUsers = []string{"runner", "gitlab-runner"}

func parsePEMCert(b []byte) (*x509.Certificate, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("not a PEM certificate")
	}
	return x509.ParseCertificate(blk.Bytes)
}

func fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var parts []string
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// apiCertCovers reports whether cur is valid for ip for at least
// apiCertRenew.
func apiCertCovers(cur *x509.Certificate, ip netip.Addr, now time.Time) bool {
	return slices.ContainsFunc(cur.IPAddresses, func(x net.IP) bool { return x.Equal(ip.AsSlice()) }) &&
		cur.NotAfter.After(now.Add(apiCertRenew))
}

// opensslSubject renders the subject of c for "openssl req -subj".
func opensslSubject(c *x509.Certificate) (string, error) {
	short := map[string]string{
		"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU",
	}
	var b strings.Builder
	for _, n := range c.Subject.Names {
		k, ok := short[n.Type.String()]
		v, isStr := n.Value.(string)
		if !ok || !isStr {
			return "", fmt.Errorf("unsupported subject attribute %s", n.Type)
		}
		v = strings.NewReplacer(`\`, `\\`, `/`, `\/`, `+`, `\+`, `=`, `\=`).Replace(v)
		b.WriteString("/" + k + "=" + v)
	}
	if b.Len() == 0 {
		return "", errors.New("empty subject")
	}
	return b.String(), nil
}

// apiCertExtensions is the openssl extension file of the new API
// certificate: the names of cur plus ip.
func apiCertExtensions(cur *x509.Certificate, ip netip.Addr) string {
	var san []string
	for _, d := range cur.DNSNames {
		san = append(san, "DNS:"+d)
	}
	have := false
	for _, x := range cur.IPAddresses {
		san = append(san, "IP:"+x.String())
		have = have || x.Equal(ip.AsSlice())
	}
	if !have {
		san = append(san, "IP:"+ip.String())
	}
	return "basicConstraints=critical,CA:FALSE\n" +
		"keyUsage=critical,digitalSignature,keyEncipherment\n" +
		"extendedKeyUsage=serverAuth\n" +
		"subjectAltName=" + strings.Join(san, ",") + "\n"
}

func randomSerial() (string, error) {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", err
	}
	return "0x" + n.Text(16), nil
}

// ensureAPICert makes the web UI/API certificate valid for the LAN address
// of the host, which the runner uses. The certificate is made and signed
// on the host (openssl with the cluster CA) and installed like "pvenode
// cert set": no private key leaves the host or appears in an argument.
// The API session of this run is re-pinned to the new certificate.
func (a *app) ensureAPICert(ctx context.Context, s *session, lan netip.Addr) error {
	h := s.onHost()
	cat := func(path string) ([]byte, error) { return h.exec(ctx, nil, nil, []string{"cat", path}) }
	curPath := pveNodeCert
	if ok, err := h.test(ctx, "test", "-f", pveCustomCert); err != nil {
		return err
	} else if ok {
		curPath = pveCustomCert
	}
	curPEM, err := cat(curPath)
	if err != nil {
		return err
	}
	cur, err := parsePEMCert(curPEM)
	if err != nil {
		return fmt.Errorf("%s: %w", curPath, err)
	}
	if apiCertCovers(cur, lan, time.Now()) {
		a.info("API certificate already valid for %s", lan)
		return nil
	}
	caPEM, err := cat(pveRootCA)
	if err != nil {
		return err
	}
	ca, err := parsePEMCert(caPEM)
	if err != nil {
		return fmt.Errorf("cluster CA: %w", err)
	}
	if err := cur.CheckSignatureFrom(ca); err != nil {
		return fmt.Errorf("the API certificate (%s) is not from the Proxmox cluster CA (custom or ACME certificate?) - left as is; add %s to it yourself: %w", curPath, lan, err)
	}
	subj, err := opensslSubject(cur)
	if err != nil {
		return err
	}
	serial, err := randomSerial()
	if err != nil {
		return err
	}

	dir, err := h.output(ctx, "mktemp", "-d", "/root/.pvelab-cert.XXXXXX")
	if err != nil {
		return err
	}
	defer func() { _ = h.quiet(context.WithoutCancel(ctx), "rm", "-rf", dir) }()
	ext, csr, crtPath := dir+"/ext.cnf", dir+"/req.csr", dir+"/cert.pem"
	if err := h.writeFile(ctx, ext, []byte(apiCertExtensions(cur, lan)), 0o600); err != nil {
		return err
	}
	if err := h.quiet(ctx, "openssl", "req", "-new", "-key", pveNodeKey, "-subj", subj, "-out", csr); err != nil {
		return fmt.Errorf("certificate request: %w", err)
	}
	if err := h.quiet(ctx, "openssl", "x509", "-req", "-in", csr, "-CA", pveRootCA, "-CAkey", pveRootCAKey,
		"-set_serial", serial, "-days", itoa(apiCertDays), "-sha256", "-extfile", ext, "-out", crtPath); err != nil {
		return fmt.Errorf("sign the API certificate: %w", err)
	}
	newPEM, err := cat(crtPath)
	if err != nil {
		return err
	}
	crt, err := parsePEMCert(newPEM)
	if err != nil {
		return err
	}
	if err := crt.CheckSignatureFrom(ca); err != nil {
		return fmt.Errorf("the new API certificate is not signed by the cluster CA - not installed: %w", err)
	}
	if !apiCertCovers(crt, lan, time.Now()) {
		return fmt.Errorf("the new API certificate does not cover %s - not installed", lan)
	}
	if err := h.quiet(ctx, "pvenode", "cert", "set", crtPath, pveNodeKey, "--force", "1", "--restart", "1"); err != nil {
		return fmt.Errorf("install the API certificate: %w", err)
	}
	a.ok("API certificate now also valid for %s (PM_API_URL: https://%s:8006/api2/json)", lan, lan)
	if s.https != nil {
		if fp := s.https.Repin(crt.Raw); fp != "" {
			a.info("new API certificate fingerprint %s (update PVE_FINGERPRINT if you pin it)", fingerprint(crt))
		}
	}
	// pveproxy restarts in the background.
	time.Sleep(pveproxyRestart)
	return nil
}

// labCAFromRunner reads the lab root CA the deploy keeps on the runner.
func labCAFromRunner(ctx context.Context, h ctr, runnerVMID int) (*x509.Certificate, string, error) {
	for _, u := range runnerUsers {
		path := "/home/" + u + "/" + labRootCACache
		ok, err := h.test(ctx, "pct", "exec", itoa(runnerVMID), "--", "test", "-f", path)
		if err != nil {
			return nil, "", err
		}
		if !ok {
			continue
		}
		out, err := h.exec(ctx, nil, nil, []string{"pct", "exec", itoa(runnerVMID), "--", "cat", path})
		if err != nil {
			return nil, "", err
		}
		ca, err := parsePEMCert(out)
		if err != nil {
			return nil, "", fmt.Errorf("%s on the runner: %w", path, err)
		}
		if !ca.IsCA || ca.CheckSignatureFrom(ca) != nil {
			return nil, "", fmt.Errorf("%s on the runner is not a self-signed CA certificate", path)
		}
		return ca, path, nil
	}
	return nil, "", nil
}

// labCAFromVault fetches the root CA from Vault's public endpoint. TLS is
// not verified here (the host does not trust the lab CA yet): the result
// is only compared with the runner's copy.
func labCAFromVault(ctx context.Context, h ctr, addr string) (*x509.Certificate, error) {
	if addr == "" {
		return nil, errors.New("no Vault guest in the declaration")
	}
	out, err := h.exec(ctx, nil, nil, []string{"curl", "-fsSk", "--max-time", "10", "https://" + addr + ":8200/v1/pki/ca/pem"})
	if err != nil {
		return nil, err
	}
	return parsePEMCert(out)
}

// trustLabCA installs the lab root CA in the host's trust store: the
// metric server checks the Alloy gateway's certificate. The certificate
// comes from the runner; a new or changed CA is only installed if Vault
// serves the same root CA (or, if Vault cannot be asked, after a
// confirmation with its fingerprint). Reports whether the host trusts it.
func (a *app) trustLabCA(ctx context.Context, h ctr, runnerVMID int, vaultAddr string) (bool, error) {
	ca, path, err := labCAFromRunner(ctx, h, runnerVMID)
	if err != nil {
		return false, err
	}
	if ca == nil {
		a.warn("lab root CA not on the runner yet (~/%s) - run harden again after the first deploy", labRootCACache)
		return false, nil
	}
	pemCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})
	cur, had, err := readHostFile(ctx, h, labRootCAHost)
	if err != nil {
		return false, err
	}
	if string(cur) != string(pemCA) {
		what := "new"
		if had {
			what = "CHANGED"
		}
		a.info("lab root CA (%s) from %s:\n  subject %s\n  SHA-256 %s", what, path, ca.Subject, fingerprint(ca))
		// Second source: Vault itself (public CA endpoint). Both must match.
		switch fromVault, verr := labCAFromVault(ctx, h, vaultAddr); {
		case verr == nil && fromVault.Equal(ca):
			a.ok("matches the root CA served by Vault (%s)", vaultAddr)
		case verr == nil:
			return false, fmt.Errorf("the lab root CA on the runner (%s) differs from the one Vault serves (%s) - not installed", fingerprint(ca), fingerprint(fromVault))
		default:
			a.warn("cannot compare with Vault (%v)", verr)
			if !a.confirm("Trust this certificate on the Proxmox host?") {
				a.warn("lab root CA not trusted: the metric server cannot reach the gateway over HTTPS")
				return false, nil
			}
		}
		if err := h.writeFile(ctx, labRootCAHost, pemCA, 0o644); err != nil {
			return false, err
		}
	}
	out, err := h.output(ctx, "update-ca-certificates")
	if err != nil {
		return false, err
	}
	if string(cur) != string(pemCA) || !strings.Contains(out, "0 added, 0 removed") {
		// pvestatd sends the metrics and reads the store at start.
		if err := h.quiet(ctx, "systemctl", "restart", "pvestatd"); err != nil {
			return false, err
		}
		a.ok("lab root CA trusted (%s)", ca.Subject.CommonName)
	} else {
		a.info("lab root CA already trusted")
	}
	return true, nil
}
