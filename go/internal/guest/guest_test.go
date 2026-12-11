package guest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type pki struct {
	dir       string
	ca, inter *x509.Certificate
	caKey     *ecdsa.PrivateKey
	interKey  *ecdsa.PrivateKey
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	p := &pki{dir: t.TempDir()}
	p.caKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p.ca = sign(t, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour * 365),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, &p.caKey.PublicKey, p.caKey)
	p.interKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p.inter = sign(t, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Intermediate"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour * 365),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, p.ca, &p.interKey.PublicKey, p.caKey)
	writePEM(t, filepath.Join(p.dir, "ca.pem"), "CERTIFICATE", p.ca.Raw)
	return p
}

func sign(t *testing.T, tmpl, parent *x509.Certificate, pub any, key *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func writePEM(t *testing.T, path, typ string, blocks ...[]byte) {
	t.Helper()
	var b []byte
	for _, d := range blocks {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: d})...)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// leaf writes cert.pem (leaf + intermediate) and key.pem and returns them.
func (p *pki) leaf(t *testing.T, name string, ips []string, valid time.Duration) (string, string, *ecdsa.PrivateKey) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(valid),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	for _, ip := range ips {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP(ip))
	}
	c := sign(t, tmpl, p.inter, &k.PublicKey, p.interKey)
	cert, key := filepath.Join(p.dir, "cert.pem"), filepath.Join(p.dir, "key.pem")
	writePEM(t, cert, "CERTIFICATE", c.Raw, p.inter.Raw)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	writePEM(t, key, "PRIVATE KEY", der)
	return cert, key, k
}

func TestCertCheck(t *testing.T) {
	p := newPKI(t)
	cert, key, _ := p.leaf(t, "vault-lxc.home.arpa", []string{"192.0.2.10"}, 90*24*time.Hour)
	ok := CertCheck{Cert: cert, Key: key, CA: filepath.Join(p.dir, "ca.pem"), Name: "vault-lxc.home.arpa",
		IPs: []string{"192.0.2.10"}, RenewBefore: 30 * 24 * time.Hour, Now: time.Now()}
	if err := ok.Check(); err != nil {
		t.Fatalf("valid certificate rejected: %v", err)
	}
	cases := map[string]func(c *CertCheck){
		"expires soon":  func(c *CertCheck) { c.RenewBefore = 100 * 24 * time.Hour },
		"other name":    func(c *CertCheck) { c.Name = "other.home.arpa" },
		"other address": func(c *CertCheck) { c.IPs = []string{"192.0.2.11"} },
		"missing alias": func(c *CertCheck) { c.AltNames = []string{"mail.home.arpa"} },
		"other root":    func(c *CertCheck) { c.CA = filepath.Join(newPKI(t).dir, "ca.pem") },
		"missing file":  func(c *CertCheck) { c.Cert = filepath.Join(p.dir, "none.pem") },
		"other key": func(c *CertCheck) {
			k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			der, _ := x509.MarshalECPrivateKey(k)
			c.Key = filepath.Join(p.dir, "other.key")
			writePEM(t, c.Key, "EC PRIVATE KEY", der)
		},
	}
	for name, mod := range cases {
		c := ok
		mod(&c)
		if err := c.Check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestWriteCertMetrics(t *testing.T) {
	p := newPKI(t)
	cert, _, _ := p.leaf(t, "a.home.arpa", nil, 48*time.Hour)
	list := filepath.Join(p.dir, "list")
	out := t.TempDir()
	_ = os.WriteFile(list, []byte("# comment\n"+cert+"\n\n"+cert+"\n"+filepath.Join(p.dir, "missing.pem")+"\n"), 0o600)
	warnings, err := WriteCertMetrics(list, out)
	if err != nil || len(warnings) != 1 || !strings.Contains(warnings[0].Error(), "missing.pem") {
		t.Fatalf("missing file not reported: %v %v", warnings, err)
	}
	data, rerr := os.ReadFile(filepath.Join(out, "homelab_certs.prom"))
	if rerr != nil {
		t.Fatal(rerr)
	}
	chain, _ := ReadChain(cert)
	want := `homelab_cert_not_after_seconds{path="` + cert + `"} ` + itoa(chain[0].NotAfter.Unix())
	if !strings.Contains(string(data), want) || strings.Count(string(data), "homelab_cert_not_after_seconds{") != 1 {
		t.Fatalf("metrics:\n%s", data)
	}
}

func itoa(n int64) string { return big.NewInt(n).String() }

func TestKeystoreMatches(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	p := newPKI(t)
	cert, key, _ := p.leaf(t, "unifi-lxc.home.arpa", nil, 48*time.Hour)
	// The keystore as the unifi role builds it.
	build := func(name, out, certFile, keyFile string) {
		t.Helper()
		cmd := exec.Command(openssl, "pkcs12", "-export", "-name", name, "-in", certFile, "-inkey", keyFile,
			"-passout", "pass:aircontrolenterprise", "-out", out)
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl: %v\n%s", err, b)
		}
	}
	ks := filepath.Join(p.dir, "keystore")
	build("unifi", ks, cert, key)
	if ok, err := KeystoreMatches(ks, "aircontrolenterprise", "unifi", cert); err != nil || !ok {
		t.Fatalf("own keystore: %v %v", ok, err)
	}
	if ok, _ := KeystoreMatches(ks, "wrong", "unifi", cert); ok {
		t.Error("wrong password matched")
	}
	if ok, _ := KeystoreMatches(filepath.Join(p.dir, "none"), "aircontrolenterprise", "unifi", cert); ok {
		t.Error("missing keystore matched")
	}
	other := filepath.Join(p.dir, "other-alias")
	build("other", other, cert, key)
	if ok, _ := KeystoreMatches(other, "aircontrolenterprise", "unifi", cert); ok {
		t.Error("keystore without the alias matched")
	}
	leafOnly := filepath.Join(p.dir, "leaf.pem")
	chain, _ := ReadChain(cert)
	writePEM(t, leafOnly, "CERTIFICATE", chain[0].Raw)
	noChain := filepath.Join(p.dir, "no-chain")
	build("unifi", noChain, leafOnly, key)
	if ok, _ := KeystoreMatches(noChain, "aircontrolenterprise", "unifi", cert); ok {
		t.Error("keystore without the intermediate matched")
	}
	renewed, _, _ := p.leaf(t, "unifi-lxc.home.arpa", nil, 48*time.Hour)
	if ok, _ := KeystoreMatches(ks, "aircontrolenterprise", "unifi", renewed); ok {
		t.Error("renewed certificate matched the old keystore")
	}
}

// fakeVault serves the endpoints the helpers use.
type fakeVault struct {
	sealed, initialized bool
	token, gotKey       string
	issued              string
	snapshot            []byte
}

// snapshotArchive builds a Raft snapshot archive with the given entries.
func snapshotArchive(t *testing.T, names ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, n := range names {
		_ = tw.WriteHeader(&tar.Header{Name: n, Mode: 0o600, Size: 4})
		_, _ = tw.Write([]byte("data"))
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/v1/sys/seal-status":
		_ = json.NewEncoder(w).Encode(map[string]bool{"initialized": f.initialized, "sealed": f.sealed})
	case "/v1/sys/unseal":
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		f.gotKey, f.sealed = b["key"], b["key"] != "k1"
		_, _ = w.Write([]byte("{}"))
	case "/v1/sys/init":
		if f.initialized {
			http.Error(w, "already", http.StatusBadRequest)
			return
		}
		f.initialized = true
		// API format (the CLI prints unseal_keys_b64 instead).
		_, _ = w.Write([]byte(`{"keys":["6b31"],"keys_base64":["k1"],"root_token":"t1"}`))
	case "/v1/sys/storage/raft/snapshot":
		if r.Header.Get("X-Vault-Token") != f.token {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		_, _ = w.Write(f.snapshot)
	case "/v1/pki_int/issue/server":
		if r.Header.Get("X-Vault-Token") != f.token {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		b, _ := io.ReadAll(r.Body)
		f.issued = string(b)
		_, _ = w.Write([]byte(`{"data":{}}`))
	default:
		http.NotFound(w, r)
	}
}

func TestVaultInitUnsealSnapshotIssue(t *testing.T) {
	f := &fakeVault{sealed: true, token: "t1"}
	f.snapshot = snapshotArchive(t, "meta.json", "state.bin", "SHA256SUMS", "SHA256SUMS.sealed")
	srv := httptest.NewServer(f)
	defer srv.Close()
	ctx := context.Background()
	dir := t.TempDir()
	initFile := filepath.Join(dir, "vault-init.json")

	if _, ok, err := ReadVaultInit(initFile); ok || err != nil {
		t.Fatalf("missing init file: %v %v", ok, err)
	}
	v := &Vault{Addr: srv.URL}
	if err := v.Init(ctx, initFile); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(initFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("init file: %v %v", fi, err)
	}
	if _, err := os.Stat(initFile + ".raw"); !os.IsNotExist(err) {
		t.Errorf("raw response left: %v", err)
	}
	if err := v.Init(ctx, initFile); err == nil {
		t.Fatal("second init overwrote the keys")
	}
	vi, ok, err := ReadVaultInit(initFile)
	if err != nil || !ok || vi.RootToken != "t1" || vi.UnsealKeysB64[0] != "k1" {
		t.Fatalf("init data: %+v %v %v", vi, ok, err)
	}

	if err := v.Unseal(ctx, vi.UnsealKeysB64[0], time.Second); err != nil || f.sealed || f.gotKey != "k1" {
		t.Fatalf("unseal: %v sealed=%v key=%q", err, f.sealed, f.gotKey)
	}
	f.sealed = true
	if err := v.Unseal(ctx, "wrong", time.Second); err == nil {
		t.Fatal("still sealed not reported")
	}

	v.Token = vi.RootToken
	backups := filepath.Join(dir, "backups")
	old := filepath.Join(backups, "vault-2000-01-01.snap")
	_ = os.MkdirAll(backups, 0o700)
	_ = os.WriteFile(old, nil, 0o600)
	_ = os.Chtimes(old, time.Now().Add(-20*24*time.Hour), time.Now().Add(-20*24*time.Hour))
	name, err := v.Snapshot(ctx, backups, 14*24*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(name); !bytes.Equal(data, f.snapshot) {
		t.Fatal("snapshot content differs")
	}
	if fi, _ := os.Stat(name); fi.Mode().Perm() != 0o600 {
		t.Errorf("snapshot mode %v", fi.Mode())
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Error("old snapshot kept")
	}
	if left, _ := filepath.Glob(filepath.Join(backups, ".vault-*")); len(left) > 0 {
		t.Errorf("temporary files left: %v", left)
	}

	// A truncated archive must not replace today's snapshot.
	good := f.snapshot
	f.snapshot = snapshotArchive(t, "meta.json", "state.bin")
	if _, err := v.Snapshot(ctx, backups, 14*24*time.Hour, time.Now()); err == nil {
		t.Fatal("incomplete snapshot accepted")
	}
	f.snapshot = good[:len(good)/2]
	if _, err := v.Snapshot(ctx, backups, 14*24*time.Hour, time.Now()); err == nil {
		t.Fatal("truncated snapshot accepted")
	}
	if data, _ := os.ReadFile(name); !bytes.Equal(data, good) {
		t.Fatal("good snapshot replaced")
	}
	if _, err := v.Snapshot(ctx, backups, time.Hour, time.Now()); err == nil {
		t.Fatal("retention below one day accepted")
	}

	var out strings.Builder
	if err := v.Issue(ctx, strings.NewReader(`{"common_name":"x"}`), &out); err != nil || f.issued != `{"common_name":"x"}` || out.String() != `{"data":{}}` {
		t.Fatalf("issue: %v %q %q", err, f.issued, out.String())
	}
	v.Token = "bad"
	if _, err := v.Snapshot(ctx, backups, 24*time.Hour, time.Now()); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("denied snapshot: %v", err)
	}
}

func TestVaultInitProtectsLeftOverRaw(t *testing.T) {
	srv := httptest.NewServer(&fakeVault{})
	defer srv.Close()
	dir := t.TempDir()
	file := filepath.Join(dir, "vault-init.json")
	if err := os.WriteFile(file+".raw", []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	v := &Vault{Addr: srv.URL}
	if err := v.Init(context.Background(), file); err == nil || !strings.Contains(err.Error(), "left-over") {
		t.Fatalf("left-over raw file not protected: %v", err)
	}
	if data, _ := os.ReadFile(file + ".raw"); string(data) != "old" {
		t.Fatal("left-over raw file overwritten")
	}
}

func TestVaultRefusesRedirect(t *testing.T) {
	var leaked string
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { leaked = r.Header.Get("X-Vault-Token") }))
	defer other.Close()
	srv := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer srv.Close()
	v := &Vault{Addr: srv.URL, Token: "secret"}
	if err := v.Issue(context.Background(), strings.NewReader("{}"), io.Discard); err == nil {
		t.Fatal("redirect followed")
	}
	if leaked != "" {
		t.Fatal("token sent to the redirect target")
	}
}

func TestWaitPath(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ns")
	if err := WaitPath(context.Background(), p, 0); err == nil {
		t.Fatal("missing path accepted")
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		_ = os.WriteFile(p, nil, 0o600)
	}()
	if err := WaitPath(context.Background(), p, 5*time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestRedirectTarget(t *testing.T) {
	r := Redirect{Port: 3000, Names: []string{"grafana.home.arpa", "grafana-lxc.home.arpa", "10.10.20.150"}}
	for _, c := range []struct{ host, uri, want string }{
		{"grafana.home.arpa", "/", "https://grafana.home.arpa:3000/"},
		{"GRAFANA-LXC.home.arpa.", "/d/x?a=1", "https://grafana-lxc.home.arpa:3000/d/x?a=1"},
		{"10.10.20.150:80", "/login", "https://10.10.20.150:3000/login"},
		{"evil.example", "/", "https://grafana.home.arpa:3000/"},
		{"grafana.home.arpa", "//evil.example/", "https://grafana.home.arpa:3000//evil.example/"},
	} {
		if got := r.Target(c.host, c.uri); got != c.want {
			t.Errorf("Target(%q, %q) = %q, want %q", c.host, c.uri, got, c.want)
		}
	}
	if got := (Redirect{Port: 443, Names: []string{"mail.home.arpa"}}).Target("x", "/"); got != "https://mail.home.arpa/" {
		t.Errorf("port 443: %q", got)
	}
	loki := Redirect{Port: 3100, Names: []string{"loki.home.arpa"}, RootPath: "/services"}
	if got := loki.Target("loki.home.arpa", "/"); got != "https://loki.home.arpa:3100/services" {
		t.Errorf("root path: %q", got)
	}
	if got := loki.Target("loki.home.arpa", "/ready"); got != "https://loki.home.arpa:3100/ready" {
		t.Errorf("root path, other URI: %q", got)
	}
	if got := loki.Target("loki.home.arpa", "/?view=all"); got != "https://loki.home.arpa:3100/services?view=all" {
		t.Errorf("root path with query: %q", got)
	}
	for _, bad := range []string{"services", "/a b", "/x%20y", "/x?y"} {
		if err := (Redirect{Listen: ":0", Port: 3100, Names: []string{"loki.home.arpa"}, RootPath: bad}).Serve(t.Context()); err == nil || !strings.Contains(err.Error(), "root path") {
			t.Errorf("root path %q: %v", bad, err)
		}
	}
}

func TestServedMatches(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	dir := t.TempDir()
	served := filepath.Join(dir, "served.pem")
	other := filepath.Join(dir, "other.pem")
	if err := os.WriteFile(served, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	// httptest always uses the same certificate: sign another one.
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "other"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}, &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "other"}}, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := srv.Listener.Addr().String()
	if ok, err := ServedMatches(t.Context(), addr, served); err != nil || !ok {
		t.Errorf("served: %v %v", ok, err)
	}
	if ok, err := ServedMatches(t.Context(), addr, other); err != nil || ok {
		t.Errorf("other: %v %v", ok, err)
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

func TestRedirectServeTLS(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "grafana.home.arpa"},
		DNSNames: []string{"grafana.home.arpa"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)

	plain, secure := freeAddr(t), freeAddr(t)
	r := Redirect{Listen: plain, TLSListen: secure, CertFile: certFile, KeyFile: keyFile, Port: 3000, Names: []string{"grafana.home.arpa"}}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- r.Serve(ctx) }()

	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	client := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "grafana.home.arpa", MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       5 * time.Second,
	}
	for _, u := range []string{"http://" + plain + "/x", "https://" + secure + "/x"} {
		var resp *http.Response
		for range 50 { // wait until the listeners are up
			if resp, err = client.Get(u); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err != nil {
			t.Fatalf("%s: %v", u, err)
		}
		_ = resp.Body.Close()
		if loc := resp.Header.Get("Location"); resp.StatusCode != http.StatusMovedPermanently || loc != "https://grafana.home.arpa:3000/x" {
			t.Fatalf("%s: %d %q", u, resp.StatusCode, loc)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	same := Redirect{Listen: freeAddr(t), TLSListen: ":443", CertFile: certFile, KeyFile: keyFile, Port: 443, Names: []string{"x"}}
	if err := same.Serve(t.Context()); err == nil || !strings.Contains(err.Error(), "port of the UI") {
		t.Fatalf("same port: %v", err)
	}
}
