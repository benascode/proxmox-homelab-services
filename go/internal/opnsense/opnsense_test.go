package opnsense

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testKey    = "testkeyAAAAAAAAAAAAAAAAAAAAAAAA"
	testSecret = "test secret with at least 32 characters"
)

func TestDeriveWebGUIKeyIsDeterministic(t *testing.T) {
	a, err := DeriveWebGUIKey(testSecret)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := DeriveWebGUIKey(testSecret)
	c, _ := DeriveWebGUIKey(testSecret + "x")
	if !a.Equal(b) || a.Equal(c) {
		t.Fatal("derivation must depend on the secret only")
	}
	if _, err := DeriveWebGUIKey(""); err == nil {
		t.Fatal("empty secret accepted")
	}
}

func TestValidateAPICredentials(t *testing.T) {
	if err := ValidateAPICredentials(testKey, testSecret); err != nil {
		t.Fatal(err)
	}
	for _, kv := range [][2]string{{"short", testSecret}, {testKey + "|x", testSecret}, {testKey, "short"}, {testKey, strings.Repeat("x", 129)}} {
		if ValidateAPICredentials(kv[0], kv[1]) == nil {
			t.Errorf("accepted %q", kv)
		}
	}
	// A GUI-generated secret (80 characters) works for the API, but cannot
	// be rendered into the config (bcrypt limit).
	gui := strings.Repeat("x", 80)
	if ValidateAPICredentials(testKey, gui) != nil || ValidateRenderSecret(gui) == nil || ValidateRenderSecret(testSecret) != nil {
		t.Error("API/render limits")
	}
}

// certFor signs a server certificate for 127.0.0.1 (self-signed if ca is nil).
func certFor(t *testing.T, key *ecdsa.PrivateKey, ca *x509.Certificate, caKey crypto.Signer, isCA bool, cn string) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
		BasicConstraintsValid: true, IsCA: isCA,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	parent, signer := tmpl, crypto.Signer(key)
	if ca != nil {
		parent, signer = ca, caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	crt, _ := x509.ParseCertificate(der)
	return crt
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pemOf(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

// fakeOPNsense records the API calls; it serves cert (with chain).
type fakeOPNsense struct {
	mu    sync.Mutex
	calls []string
	cas   []string // descriptions of imported CAs
	certs map[string]string
	// dropRestart closes the connection on the web GUI restart without
	// an answer, like a real restart that is not deferred long enough.
	dropRestart bool
}

func (f *fakeOPNsense) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if k, s, ok := r.BasicAuth(); !ok || k != testKey || s != testSecret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		f.calls = append(f.calls, r.URL.Path)
		var body map[string]map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/api/trust/ca/search":
			rows := []map[string]string{}
			for _, d := range f.cas {
				rows = append(rows, map[string]string{"descr": d})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"rows": rows})
		case "/api/trust/ca/add":
			if body["ca"]["action"] != "existing" || !strings.Contains(body["ca"]["crt_payload"], "BEGIN CERTIFICATE") {
				t.Errorf("ca add: %v", body)
			}
			f.cas = append(f.cas, body["ca"]["descr"])
			_, _ = w.Write([]byte(`{"result":"saved","uuid":"x"}`))
		case "/api/trust/cert/set/" + WebGUICertUUID:
			f.certs = body["cert"]
			_, _ = w.Write([]byte(`{"result":"saved"}`))
		case "/api/core/service/restart/webgui":
			if f.dropRestart {
				conn, _, err := http.NewResponseController(w).Hijack()
				if err == nil {
					_ = conn.Close()
				}
				return
			}
			_, _ = w.Write([]byte(`{"result":"ok"}`))
		default:
			http.NotFound(w, r)
		}
	})
}

func startTLS(t *testing.T, h http.Handler, chain []*x509.Certificate, key crypto.Signer) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	c := tls.Certificate{PrivateKey: key}
	for _, x := range chain {
		c.Certificate = append(c.Certificate, x.Raw)
	}
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestInstallOverInitialCertificate(t *testing.T) {
	guiKey, _ := DeriveWebGUIKey(testSecret)
	initial := certFor(t, guiKey, nil, nil, false, "opnsense.home.arpa")
	f := &fakeOPNsense{}
	srv := startTLS(t, f.handler(t), []*x509.Certificate{initial}, guiKey)

	rootKey, intKey, leafKey := newKey(t), newKey(t), newKey(t)
	root := certFor(t, rootKey, nil, nil, true, "Lab Root")
	inter := certFor(t, intKey, root, rootKey, true, "Lab Intermediate")
	leaf := certFor(t, leafKey, inter, intKey, false, "opnsense.home.arpa")
	pool := x509.NewCertPool()
	pool.AddCert(root)

	c, err := NewClient(srv.URL, testKey, testSecret, pool, nil)
	if err != nil {
		t.Fatal(err)
	}
	served, _, err := c.ServedLeaf(t.Context())
	if err != nil || !c.IsInitial(served) {
		t.Fatalf("initial certificate not accepted as pinned: %v", err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(leafKey)
	b := Bundle{
		Certificate: pemOf(leaf),
		PrivateKey:  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
		CAChain:     []string{pemOf(inter), pemOf(root)},
	}
	if err := c.InstallWebGUICert(t.Context(), b, root); err != nil {
		t.Fatal(err)
	}
	if len(f.cas) != 2 || !strings.HasPrefix(f.cas[0], "Lab Root (lab PKI ") || !strings.HasPrefix(f.cas[1], "Lab Intermediate") {
		t.Fatalf("CAs: %v", f.cas)
	}
	if f.certs["action"] != "import" || !strings.Contains(f.certs["prv_payload"], "PRIVATE KEY") {
		t.Fatalf("cert: %v", f.certs)
	}
	// A second run imports no CA again; a restart that drops the
	// connection is not an error.
	f.mu.Lock()
	f.dropRestart = true
	f.mu.Unlock()
	if err := c.InstallWebGUICert(t.Context(), b, root); err != nil || len(f.cas) != 2 {
		t.Fatalf("second run: %v %v", err, f.cas)
	}
	if last := f.calls[len(f.calls)-1]; last != "/api/core/service/restart/webgui" {
		t.Fatalf("last call %s", last)
	}
}

func TestInitialRefusedAfterEnrollment(t *testing.T) {
	guiKey, _ := DeriveWebGUIKey(testSecret)
	initial := certFor(t, guiKey, nil, nil, false, "opnsense.home.arpa")
	f := &fakeOPNsense{}
	srv := startTLS(t, f.handler(t), []*x509.Certificate{initial}, guiKey)
	c, err := NewClient(srv.URL, testKey, testSecret, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.AllowInitial = false
	if _, _, err := c.ServedLeaf(t.Context()); err == nil {
		t.Fatal("initial certificate accepted after enrollment")
	}
}

func TestRejectsUnknownServer(t *testing.T) {
	other := newKey(t)
	f := &fakeOPNsense{}
	srv := startTLS(t, f.handler(t), []*x509.Certificate{certFor(t, other, nil, nil, false, "mitm")}, other)
	c, err := NewClient(srv.URL, testKey, testSecret, x509.NewCertPool(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.ServedLeaf(t.Context()); err == nil {
		t.Fatal("unknown certificate accepted")
	}
	if err := c.InstallWebGUICert(t.Context(), Bundle{Certificate: "x", PrivateKey: "y"}, nil); err == nil {
		t.Fatal("install against unknown server")
	}
	if len(f.calls) != 0 {
		t.Fatalf("credentials sent to an unknown server: %v", f.calls)
	}
}

func TestLabChainMustMatchAddress(t *testing.T) {
	rootKey, leafKey := newKey(t), newKey(t)
	root := certFor(t, rootKey, nil, nil, true, "Lab Root")
	leaf := certFor(t, leafKey, root, rootKey, false, "opnsense")
	pool := x509.NewCertPool()
	pool.AddCert(root)
	srv := startTLS(t, (&fakeOPNsense{}).handler(t), []*x509.Certificate{leaf}, leafKey)
	ok, _ := NewClient(srv.URL, testKey, testSecret, pool, nil)
	if _, _, err := ok.ServedLeaf(t.Context()); err != nil {
		t.Fatalf("lab chain for 127.0.0.1 rejected: %v", err)
	}
	wrong, _ := NewClient(srv.URL, testKey, testSecret, pool, []string{"10.10.10.1"})
	if _, _, err := wrong.ServedLeaf(t.Context()); err == nil {
		t.Fatal("certificate without the required address accepted")
	}
}

func TestParseBundle(t *testing.T) {
	for _, in := range []string{`{"data":{"certificate":"c","private_key":"k","ca_chain":["a"]}}`, `{"certificate":"c","private_key":"k"}`} {
		if b, err := ParseBundle(strings.NewReader(in)); err != nil || b.Certificate != "c" {
			t.Errorf("%s: %+v %v", in, b, err)
		}
	}
	if _, err := ParseBundle(strings.NewReader(`{"data":{}}`)); err == nil {
		t.Fatal("empty bundle accepted")
	}
}

func TestInstallRejectsBadBundleBeforeChanges(t *testing.T) {
	guiKey, _ := DeriveWebGUIKey(testSecret)
	initial := certFor(t, guiKey, nil, nil, false, "opnsense.home.arpa")
	f := &fakeOPNsense{}
	srv := startTLS(t, f.handler(t), []*x509.Certificate{initial}, guiKey)
	rootKey, otherRootKey, leafKey := newKey(t), newKey(t), newKey(t)
	root := certFor(t, rootKey, nil, nil, true, "Lab Root")
	otherRoot := certFor(t, otherRootKey, nil, nil, true, "Other Root")
	foreign := certFor(t, leafKey, otherRoot, otherRootKey, false, "opnsense.home.arpa")
	good := certFor(t, leafKey, root, rootKey, false, "opnsense.home.arpa")
	keyDER, _ := x509.MarshalPKCS8PrivateKey(leafKey)
	wrongDER, _ := x509.MarshalPKCS8PrivateKey(newKey(t))
	pemKey := func(der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	c, err := NewClient(srv.URL, testKey, testSecret, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string]Bundle{
		"other CA":  {Certificate: pemOf(foreign), PrivateKey: pemKey(keyDER), CAChain: []string{pemOf(otherRoot)}},
		"wrong key": {Certificate: pemOf(good), PrivateKey: pemKey(wrongDER), CAChain: []string{pemOf(root)}},
	} {
		if err := c.InstallWebGUICert(t.Context(), b, root); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if len(f.calls) != 0 {
		t.Fatalf("API called before the bundle was verified: %v", f.calls)
	}
}

// expiredLeaf signs a leaf for 127.0.0.1 that expired a minute ago (the
// test CAs are valid from an hour ago).
func expiredLeaf(t *testing.T, key *ecdsa.PrivateKey, ca *x509.Certificate, caKey crypto.Signer) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "opnsense"},
		NotBefore: time.Now().Add(-30 * time.Minute), NotAfter: time.Now().Add(-time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	crt, _ := x509.ParseCertificate(der)
	return crt
}

func TestExpiredLabCertificateOnlyForRenewal(t *testing.T) {
	rootKey, leafKey := newKey(t), newKey(t)
	root := certFor(t, rootKey, nil, nil, true, "Lab Root")
	pool := x509.NewCertPool()
	pool.AddCert(root)
	srv := startTLS(t, (&fakeOPNsense{}).handler(t), []*x509.Certificate{expiredLeaf(t, leafKey, root, rootKey)}, leafKey)

	strict, _ := NewClient(srv.URL, testKey, testSecret, pool, nil)
	if _, _, err := strict.ServedLeaf(t.Context()); err == nil {
		t.Fatal("expired certificate accepted without AllowExpired")
	}
	renew, _ := NewClient(srv.URL, testKey, testSecret, pool, nil)
	renew.AllowExpired = true
	if _, _, err := renew.ServedLeaf(t.Context()); err != nil || !renew.ServedExpired() {
		t.Fatalf("expired lab certificate refused for renewal: %v", err)
	}
	wrongIP, _ := NewClient(srv.URL, testKey, testSecret, pool, []string{"10.10.10.1"})
	wrongIP.AllowExpired = true
	if _, _, err := wrongIP.ServedLeaf(t.Context()); err == nil {
		t.Fatal("expired certificate for another address accepted")
	}

	// Expired and from another CA: still refused.
	otherKey := newKey(t)
	other := certFor(t, otherKey, nil, nil, true, "Other Root")
	srv2 := startTLS(t, (&fakeOPNsense{}).handler(t), []*x509.Certificate{expiredLeaf(t, leafKey, other, otherKey)}, leafKey)
	foreign, _ := NewClient(srv2.URL, testKey, testSecret, pool, nil)
	foreign.AllowExpired = true
	if _, _, err := foreign.ServedLeaf(t.Context()); err == nil || foreign.ServedExpired() {
		t.Fatal("expired certificate of another CA accepted")
	}

	// Expired leaf from an intermediate that has expired as well: refused
	// (the rewound check time must not cover the issuers).
	intKey := newKey(t)
	itmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "Old Intermediate"},
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-30 * time.Second),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	ider, err := x509.CreateCertificate(rand.Reader, itmpl, root, &intKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	inter, _ := x509.ParseCertificate(ider)
	srv3 := startTLS(t, (&fakeOPNsense{}).handler(t), []*x509.Certificate{expiredLeaf(t, leafKey, inter, intKey), inter}, leafKey)
	oldChain, _ := NewClient(srv3.URL, testKey, testSecret, pool, nil)
	oldChain.AllowExpired = true
	if _, _, err := oldChain.ServedLeaf(t.Context()); err == nil || oldChain.ServedExpired() {
		t.Fatal("expired leaf with an expired intermediate accepted")
	}
}
