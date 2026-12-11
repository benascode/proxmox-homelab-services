package guest

import (
	"bufio"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ReadChain parses all certificates of a PEM file (leaf first).
func ReadChain(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%s: no certificate", path)
	}
	return certs, nil
}

// ReadKey parses a PEM private key (PKCS#1, PKCS#8 or SEC 1).
func ReadKey(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(data)
	if b == nil {
		return nil, fmt.Errorf("%s: no PEM key", path)
	}
	var k any
	switch b.Type {
	case "RSA PRIVATE KEY":
		k, err = x509.ParsePKCS1PrivateKey(b.Bytes)
	case "EC PRIVATE KEY":
		k, err = x509.ParseECPrivateKey(b.Bytes)
	default:
		k, err = x509.ParsePKCS8PrivateKey(b.Bytes)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%s: unsupported key type %T", path, k)
	}
	return s, nil
}

// CertCheck describes what a server certificate must satisfy.
type CertCheck struct {
	Cert, Key, CA string   // chain (leaf first), private key, root CA
	Name          string   // DNS name the leaf must be valid for
	AltNames      []string // further DNS names the leaf must be valid for
	IPs           []string // addresses the leaf must be valid for
	RenewBefore   time.Duration
	Now           time.Time
}

// Check returns nil if the certificate chains to the root CA, matches name
// and addresses, belongs to the key and is valid for longer than
// RenewBefore; otherwise the reason it has to be reissued.
func (c CertCheck) Check() error {
	chain, err := ReadChain(c.Cert)
	if err != nil {
		return err
	}
	leaf := chain[0]
	if left := leaf.NotAfter.Sub(c.Now); left <= c.RenewBefore {
		return fmt.Errorf("expires %s (in %s)", leaf.NotAfter.Format(time.RFC3339), left.Round(time.Hour))
	}
	roots, err := ReadChain(c.CA)
	if err != nil {
		return err
	}
	opts := x509.VerifyOptions{
		Roots:         x509.NewCertPool(),
		Intermediates: x509.NewCertPool(),
		DNSName:       c.Name,
		CurrentTime:   c.Now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, r := range roots {
		opts.Roots.AddCert(r)
	}
	for _, i := range chain[1:] {
		opts.Intermediates.AddCert(i)
	}
	if _, err := leaf.Verify(opts); err != nil {
		return err
	}
	for _, h := range append(append([]string{}, c.AltNames...), c.IPs...) {
		if err := leaf.VerifyHostname(h); err != nil {
			return err
		}
	}
	key, err := ReadKey(c.Key)
	if err != nil {
		return err
	}
	type equaler interface{ Equal(crypto.PublicKey) bool }
	if pub, ok := key.Public().(equaler); !ok || !pub.Equal(leaf.PublicKey) {
		return errors.New("private key does not belong to the certificate")
	}
	return nil
}

// WriteCertMetrics writes homelab_cert_not_after_seconds for every
// certificate listed (one path per line) in list into dir/homelab_certs.prom
// (textfile collector format, written atomically). Unreadable entries are
// skipped and returned as warnings (the Grafana rule for a missing metric
// covers them).
func WriteCertMetrics(list, dir string) (warnings []error, err error) {
	f, err := os.Open(list)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var b strings.Builder
	b.WriteString("# HELP homelab_cert_not_after_seconds Expiry of a lab certificate (Unix time).\n")
	b.WriteString("# TYPE homelab_cert_not_after_seconds gauge\n")
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.TrimSpace(sc.Text())
		if p == "" || strings.HasPrefix(p, "#") || seen[p] {
			continue
		}
		seen[p] = true
		chain, err := ReadChain(p)
		if err != nil {
			warnings = append(warnings, err)
			continue
		}
		fmt.Fprintf(&b, "homelab_cert_not_after_seconds{path=%q} %d\n", p, chain[0].NotAfter.Unix())
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return warnings, WriteFileAtomic(filepath.Join(dir, "homelab_certs.prom"), []byte(b.String()), 0o644)
}

// WriteFileAtomic writes data to a temporary file in the same directory
// and renames it over path (created with mode; the directory must exist).
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// ServedMatches reports whether the TLS server at addr presents the leaf
// of the certificate file (a service that has not reloaded after a
// renewal still serves the old one). Only the leaf is compared, the chain
// is not verified here.
func ServedMatches(ctx context.Context, addr, certFile string) (bool, error) {
	chain, err := ReadChain(certFile)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// No chain verification: only the leaf is compared with the file.
	d := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	peers := conn.(*tls.Conn).ConnectionState().PeerCertificates
	return len(peers) > 0 && peers[0].Equal(chain[0]), nil
}
