package config

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/benascode/proxmox-homelab-services/go/internal/opnsense"
)

func testValues() OPNsenseValues {
	return OPNsenseValues{
		WANAddress: "203.0.113.10", WANPrefix: 26, WANGateway: "203.0.113.1", RootPassword: "correct horse battery",
		APIKey: "testkeyAAAAAAAAAAAAAAAAAAAAAAAA", APISecret: "test secret with at least 32 characters",
	}
}

func TestRenderRepositoryConfig(t *testing.T) {
	xml, err := os.ReadFile(filepath.Join("..", "..", "..", "config", "opnsense-config.xml"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := RenderOPNsense(xml, testValues(), "opnsense.home.arpa")
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{"<ipaddr>203.0.113.10</ipaddr>\n      <subnet>26</subnet>", "<gateway>203.0.113.1</gateway>"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s", want)
		}
	}
	hash := regexp.MustCompile(`<password>([^<]+)</password>`).FindStringSubmatch(s)
	if hash == nil || !strings.HasPrefix(hash[1], "$2y$11$") {
		t.Fatalf("password hash: %v", hash)
	}
	if bcrypt.CompareHashAndPassword([]byte("$2a$"+strings.TrimPrefix(hash[1], "$2y$")), []byte("correct horse battery")) != nil {
		t.Fatal("hash does not match the password")
	}
	crt := regexp.MustCompile(`<crt>([^<]+)</crt>`).FindStringSubmatch(s)
	raw, err := base64.StdEncoding.DecodeString(crt[1])
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(raw)
	if b == nil || b.Type != "CERTIFICATE" {
		t.Fatal("certificate not PEM")
	}
	// The initial GUI key derives from the API secret (pinned by the runner).
	leaf, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	want, err := opnsense.DeriveWebGUIKey(testValues().APISecret)
	if err != nil {
		t.Fatal(err)
	}
	if pub, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&want.PublicKey) {
		t.Fatal("web GUI key is not the derived one")
	}
	if !strings.Contains(s, "<key>testkeyAAAAAAAAAAAAAAAAAAAAAAAA</key>") || !strings.Contains(s, "<protocol>https</protocol>") {
		t.Fatal("API key or https missing")
	}
	api := regexp.MustCompile(`<secret>([^<]+)</secret>`).FindStringSubmatch(s)
	if api == nil || bcrypt.CompareHashAndPassword([]byte("$2a$"+strings.TrimPrefix(api[1], "$2y$")), []byte(testValues().APISecret)) != nil {
		t.Fatalf("API secret hash: %v", api)
	}
}

func TestRenderRequiresAllPlaceholders(t *testing.T) {
	xml := []byte("<a>@WAN_ADDRESS@</a><b>@WAN_PREFIX@</b><c>@WAN_GATEWAY@</c><d>@ROOT_PASSWORD_HASH@</d><e>@WEBGUI_CRT@</e><f>@API_KEY@</f><g>@API_SECRET_HASH@</g>")
	if _, err := RenderOPNsense(xml, testValues(), "h"); err == nil || !strings.Contains(err.Error(), "@WEBGUI_PRV@") {
		t.Fatalf("got %v", err)
	}
}

func TestRenderRejectsLeftovers(t *testing.T) {
	all := "@WAN_ADDRESS@@WAN_PREFIX@@WAN_GATEWAY@@ROOT_PASSWORD_HASH@@WEBGUI_CRT@@WEBGUI_PRV@@API_KEY@@API_SECRET_HASH@"
	if _, err := RenderOPNsense([]byte("<x>@SOMETHING_ELSE@</x>"+all), testValues(), "h"); err == nil || !strings.Contains(err.Error(), "@SOMETHING_ELSE@") {
		t.Fatalf("got %v", err)
	}
}

func TestOPNsenseValidation(t *testing.T) {
	cases := map[string]func(*OPNsenseValues){
		"bad address":     func(v *OPNsenseValues) { v.WANAddress = "x" },
		"gateway outside": func(v *OPNsenseValues) { v.WANGateway = "198.51.100.1" },
		"short password":  func(v *OPNsenseValues) { v.RootPassword = "short" },
		"prefix":          func(v *OPNsenseValues) { v.WANPrefix = 32 },
		"api key":         func(v *OPNsenseValues) { v.APIKey = "short|x" },
		"api secret":      func(v *OPNsenseValues) { v.APISecret = "short" },
		"bcrypt limit":    func(v *OPNsenseValues) { v.APISecret = strings.Repeat("x", 73) },
	}
	for name, mod := range cases {
		v := testValues()
		mod(&v)
		if v.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := testValues().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestOPNsenseValuesFromEnv(t *testing.T) {
	t.Setenv(EnvOPNsenseWANAddress, "203.0.113.10")
	t.Setenv(EnvOPNsenseWANGateway, "203.0.113.1")
	t.Setenv(EnvOPNsenseWANPrefix, "")
	t.Setenv(EnvOPNsenseRootPassword, "correct horse battery")
	t.Setenv(opnsense.EnvAPIKey, testValues().APIKey)
	t.Setenv(opnsense.EnvAPISecret, testValues().APISecret)
	v, err := OPNsenseValuesFromEnv()
	if err != nil || v.WANPrefix != 24 {
		t.Fatalf("%+v %v", v, err)
	}
	t.Setenv(EnvOPNsenseWANPrefix, "abc")
	if _, err := OPNsenseValuesFromEnv(); err == nil {
		t.Fatal("bad prefix accepted")
	}
}
