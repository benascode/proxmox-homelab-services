package opnsense

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// WebGUICertUUID is the certificate entry of the web GUI in
// config/opnsense-config.xml (system/webgui/ssl-certref points to it).
const WebGUICertUUID = "926b3bdb-3588-452f-b6ba-7814a88dd831"

// Client is an API client for one firewall. The server is authenticated
// before any request: its certificate must chain to the lab root CA, or be
// the initial certificate whose key derives from the API secret.
type Client struct {
	BaseURL   string // e.g. https://10.10.10.1
	Key       string
	Secret    string
	Roots     *x509.CertPool // lab root CA; nil before the PKI exists
	ServerIPs []string       // the lab leaf must be valid for these (default: URL host)
	pinned    *ecdsa.PublicKey
	http      *http.Client
	// AllowInitial accepts the initial certificate (key derived from the
	// API secret). Only until the lab certificate is installed: afterwards
	// a leaked config ISO must not identify the firewall any more.
	AllowInitial bool
	// AllowExpired accepts a lab certificate whose only fault is that it
	// has expired (chain and names valid at its last valid second). Only
	// for renewing the web GUI certificate: without it an expired
	// certificate would lock out the renewal that replaces it.
	AllowExpired bool
	// servedExpired records that such a certificate was accepted.
	servedExpired atomic.Bool
	// CertNames are DNS names a new web GUI certificate must contain
	// (checked before it is installed; not needed for the connection).
	CertNames []string
	// PendingFile (optional) marks saved but not yet applied Unbound
	// changes across runs.
	PendingFile string
	// lookup resolves a name with Unbound (tests replace it).
	lookup func(ctx context.Context, name string) ([]string, error)
}

// NewClient prepares a client; it does not connect.
func NewClient(baseURL, key, secret string, roots *x509.CertPool, serverIPs []string) (*Client, error) {
	if err := ValidateAPICredentials(key, secret); err != nil {
		return nil, err
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("%q is not an https:// base URL", baseURL)
	}
	derived, err := DeriveWebGUIKey(secret)
	if err != nil {
		return nil, err
	}
	if len(serverIPs) == 0 {
		serverIPs = []string{u.Hostname()}
	}
	c := &Client{
		BaseURL: strings.TrimSuffix(baseURL, "/"), Key: key, Secret: secret,
		Roots: roots, ServerIPs: serverIPs, pinned: &derived.PublicKey, AllowInitial: true,
	}
	c.http = &http.Client{
		Timeout: 60 * time.Second,
		// Fixed API endpoints: a redirect (e.g. to http://) would carry the
		// credentials or the private key elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("OPNsense API: redirect refused")
		},
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				// The chain is verified in VerifyConnection (lab root CA or
				// pinned initial key); Go's own check would reject both
				// the self-signed initial certificate and an IP-only SAN
				// mismatch handled there.
				InsecureSkipVerify: true,
				VerifyConnection:   c.verify,
			},
		},
	}
	return c, nil
}

// verify accepts the lab chain (valid for every ServerIPs entry) or the
// initial certificate (its public key is the derived one).
func (c *Client) verify(cs tls.ConnectionState) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("no server certificate")
	}
	leaf := cs.PeerCertificates[0]
	if c.Roots != nil {
		opts := x509.VerifyOptions{
			Roots: c.Roots, Intermediates: x509.NewCertPool(),
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		for _, ic := range cs.PeerCertificates[1:] {
			opts.Intermediates.AddCert(ic)
		}
		_, err := leaf.Verify(opts)
		expired := false
		if c.AllowExpired && isExpired(err) && time.Now().After(leaf.NotAfter) {
			// Same check at the last second the leaf was valid: only the
			// expiry may be wrong.
			// The issuers must be valid today, and the leaf expired at
			// most expiredGrace ago (the renewal runs weekly).
			opts.CurrentTime = leaf.NotAfter.Add(-time.Second)
			var chains [][]*x509.Certificate
			chains, err = leaf.Verify(opts)
			if err == nil && time.Since(leaf.NotAfter) > expiredGrace {
				err = fmt.Errorf("the lab certificate expired more than %s ago", expiredGrace)
			}
			if err == nil && !issuersValidNow(chains) {
				err = errors.New("an issuer of the expired lab certificate is not valid today")
			}
			expired = err == nil
		}
		if err == nil {
			for _, ip := range c.ServerIPs {
				if err := leaf.VerifyHostname(ip); err != nil {
					return err
				}
			}
			if expired {
				c.servedExpired.Store(true)
			}
			return nil
		}
	}
	if c.AllowInitial && c.IsInitial(leaf) {
		return nil
	}
	return fmt.Errorf("server certificate %q is neither from the lab PKI nor the initial one", leaf.Subject.CommonName)
}

// expiredGrace limits how long after its expiry a lab certificate is
// still accepted for its renewal.
const expiredGrace = 180 * 24 * time.Hour

// issuersValidNow reports whether one chain has every certificate above
// the leaf valid at the current time.
func issuersValidNow(chains [][]*x509.Certificate) bool {
	now := time.Now()
	for _, ch := range chains {
		ok := true
		for _, c := range ch[1:] {
			if now.Before(c.NotBefore) || now.After(c.NotAfter) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func isExpired(err error) bool {
	var inv x509.CertificateInvalidError
	return errors.As(err, &inv) && inv.Reason == x509.Expired
}

// ServedExpired reports whether an expired lab certificate was accepted
// (AllowExpired) on a connection of this client.
func (c *Client) ServedExpired() bool { return c.servedExpired.Load() }

// IsInitial reports whether leaf is the initial web GUI certificate (its
// key derives from the API secret).
func (c *Client) IsInitial(leaf *x509.Certificate) bool {
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	return ok && pub.Equal(c.pinned)
}

// apiError is a failed API call with OPNsense's validation messages.
type apiError struct {
	path string
	body string
}

func (e *apiError) Error() string { return fmt.Sprintf("OPNsense API %s: %s", e.path, e.body) }

func (c *Client) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.Key, c.Secret)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return &apiError{path, fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return &apiError{path, fmt.Sprintf("unexpected response %q", truncate(string(data), 200))}
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

type saveResult struct {
	Result      string         `json:"result"`
	UUID        string         `json:"uuid"`
	Validations map[string]any `json:"validations"`
}

func (r saveResult) err(path string) error {
	if r.Result == "saved" {
		return nil
	}
	v, _ := json.Marshal(r.Validations)
	return &apiError{path, fmt.Sprintf("result %q %s", r.Result, v)}
}

// caDescr names an imported CA after its subject and fingerprint, which
// makes the import idempotent (the search finds it again).
func caDescr(ca *x509.Certificate) string {
	sum := sha256.Sum256(ca.Raw)
	return fmt.Sprintf("%s (lab PKI %s)", ca.Subject.CommonName, hex.EncodeToString(sum[:8]))
}

// ensureCA imports the CA unless an entry with its description exists.
func (c *Client) ensureCA(ctx context.Context, ca *x509.Certificate) (added bool, err error) {
	descr := caDescr(ca)
	var found struct {
		Rows []struct {
			Descr string `json:"descr"`
		} `json:"rows"`
	}
	search := map[string]any{"current": 1, "rowCount": -1, "searchPhrase": descr}
	if err := c.call(ctx, http.MethodPost, "/api/trust/ca/search", search, &found); err != nil {
		return false, err
	}
	for _, r := range found.Rows {
		if r.Descr == descr {
			return false, nil
		}
	}
	var res saveResult
	in := map[string]any{"ca": map[string]string{
		"action": "existing", "descr": descr,
		"crt_payload": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})),
	}}
	if err := c.call(ctx, http.MethodPost, "/api/trust/ca/add", in, &res); err != nil {
		return false, err
	}
	return true, res.err("/api/trust/ca/add")
}

// Bundle is a certificate from the lab PKI as Vault returns it.
type Bundle struct {
	Certificate string   `json:"certificate"`
	PrivateKey  string   `json:"private_key"`
	CAChain     []string `json:"ca_chain"`
}

// ParseBundle reads Vault's issue response ({"data": {...}} or the data
// object itself).
func ParseBundle(r io.Reader) (Bundle, error) {
	var raw struct {
		Data *Bundle `json:"data"`
		Bundle
	}
	if err := json.NewDecoder(io.LimitReader(r, 1<<20)).Decode(&raw); err != nil {
		return Bundle{}, fmt.Errorf("certificate bundle: %w", err)
	}
	b := raw.Bundle
	if raw.Data != nil {
		b = *raw.Data
	}
	if b.Certificate == "" || b.PrivateKey == "" {
		return Bundle{}, errors.New("certificate bundle: certificate or private_key missing")
	}
	return b, nil
}

// ParseCerts parses every certificate of the PEM strings.
func ParseCerts(pems ...string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for _, p := range pems {
		rest := []byte(p)
		for {
			var b *pem.Block
			b, rest = pem.Decode(rest)
			if b == nil {
				break
			}
			if b.Type != "CERTIFICATE" {
				continue
			}
			crt, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, err
			}
			out = append(out, crt)
		}
	}
	return out, nil
}

// InstallWebGUICert imports the root and intermediate CAs (once), replaces
// the web GUI certificate (OPNsense links it to its issuing CA, so the GUI
// serves the chain) and restarts the GUI. root is the lab root CA.
func (c *Client) InstallWebGUICert(ctx context.Context, b Bundle, root *x509.Certificate) error {
	leaves, err := ParseCerts(b.Certificate)
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	if len(leaves) != 1 {
		return errors.New("certificate: want exactly one PEM certificate")
	}
	cas, err := c.checkBundle(b, leaves[0], root)
	if err != nil {
		return err
	}
	for _, ca := range cas {
		if _, err := c.ensureCA(ctx, ca); err != nil {
			return err
		}
	}
	var res saveResult
	path := "/api/trust/cert/set/" + WebGUICertUUID
	in := map[string]any{"cert": map[string]string{
		"action": "import", "descr": "Web GUI TLS certificate (lab PKI)",
		"crt_payload": strings.TrimSpace(b.Certificate) + "\n",
		"prv_payload": strings.TrimSpace(b.PrivateKey) + "\n",
	}}
	if err := c.call(ctx, http.MethodPost, path, in, &res); err != nil {
		return err
	}
	if err := res.err(path); err != nil {
		return err
	}
	// The restart can drop the connection before OPNsense answers (seen
	// as EOF). Only an HTTP error is fatal here: the caller verifies that
	// the new certificate is served (see webgui-cert-install).
	err = c.call(ctx, http.MethodPost, "/api/core/service/restart/webgui", map[string]string{}, nil)
	var apiErr *apiError
	if err != nil && !errors.As(err, &apiErr) {
		return nil
	}
	return err
}

// checkBundle verifies the bundle before anything changes on the firewall:
// the key belongs to the leaf, the leaf is a server certificate of the lab
// PKI valid for every ServerIPs entry. It returns the CAs of the verified
// chain, root first (an intermediate imported later is linked to it).
func (c *Client) checkBundle(b Bundle, leaf, root *x509.Certificate) ([]*x509.Certificate, error) {
	if _, err := tls.X509KeyPair([]byte(b.Certificate), []byte(b.PrivateKey)); err != nil {
		return nil, fmt.Errorf("certificate and key do not match: %w", err)
	}
	chain, err := ParseCerts(b.CAChain...)
	if err != nil {
		return nil, fmt.Errorf("ca_chain: %w", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	opts := x509.VerifyOptions{Roots: roots, Intermediates: x509.NewCertPool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, ca := range chain {
		opts.Intermediates.AddCert(ca)
	}
	chains, err := leaf.Verify(opts)
	if err != nil {
		return nil, fmt.Errorf("certificate does not chain to the lab root CA: %w", err)
	}
	for _, name := range append(append([]string{}, c.ServerIPs...), c.CertNames...) {
		if err := leaf.VerifyHostname(name); err != nil {
			return nil, fmt.Errorf("certificate: %w", err)
		}
	}
	verified := chains[0][1:] // issuer ... root
	cas := make([]*x509.Certificate, 0, len(verified))
	for i := len(verified) - 1; i >= 0; i-- {
		cas = append(cas, verified[i])
	}
	return cas, nil
}

// ServedLeaf returns the certificate the web GUI presents (after the
// server passed verify).
func (c *Client) ServedLeaf(ctx context.Context) (*x509.Certificate, []*x509.Certificate, error) {
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return nil, nil, err
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "443")
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	d := tls.Dialer{Config: c.http.Transport.(*http.Transport).TLSClientConfig.Clone()}
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, nil, err
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	return certs[0], certs[1:], nil
}
