package wg

import (
	"net/netip"
	"strings"
	"testing"
)

func TestPublicKeyKnownPair(t *testing.T) {
	// RFC 7748 6.1: Alice's private and public key.
	priv := "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo="
	want := "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
	got, err := PublicKey(priv)
	if err != nil || got != want {
		t.Fatalf("PublicKey = %q, %v; want %q", got, err, want)
	}
}

func TestGenerateAndValidate(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := k
	bad.Peer = bad.Server
	if bad.Validate() == nil {
		t.Error("equal keys accepted")
	}
	if (Keys{Server: "x", Peer: k.Peer}).Validate() == nil {
		t.Error("malformed / missing keys accepted")
	}
}

func TestKeysFromEnv(t *testing.T) {
	k, _ := Generate()
	t.Setenv(EnvServerKey, k.Server+"\n")
	t.Setenv(EnvPeerKey, k.Peer)
	t.Setenv(EnvPresharedKey, "")
	if _, err := KeysFromEnv(); err == nil || !strings.Contains(err.Error(), EnvPresharedKey) {
		t.Fatalf("missing PSK not reported: %v", err)
	}
	t.Setenv(EnvPresharedKey, k.Preshared)
	got, err := KeysFromEnv()
	if err != nil || got != k {
		t.Fatalf("KeysFromEnv = %+v, %v", got, err)
	}
}

func TestClientConfig(t *testing.T) {
	k, _ := Generate()
	p := Peer{
		Address: netip.MustParsePrefix("10.10.30.2/32"), DNS: netip.MustParseAddr("10.10.10.1"),
		Endpoint:   netip.MustParseAddrPort("203.0.113.10:51820"),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.10.10.0/24"), netip.MustParsePrefix("10.10.20.0/24")},
		Domain:     "home.arpa",
	}
	cfg, err := ClientConfig(k, p)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := PublicKey(k.Server)
	for _, want := range []string{
		"PrivateKey = " + k.Peer, "Address = 10.10.30.2/32", "DNS = 10.10.10.1, home.arpa",
		"PublicKey = " + pub, "PresharedKey = " + k.Preshared, "Endpoint = 203.0.113.10:51820",
		"AllowedIPs = 10.10.10.0/24, 10.10.20.0/24",
	} {
		if !strings.Contains(cfg, want+"\n") {
			t.Errorf("missing %q in\n%s", want, cfg)
		}
	}
	if strings.Contains(cfg, k.Server) {
		t.Error("server private key in the peer configuration")
	}
	if _, err := ClientConfig(k, Peer{}); err == nil {
		t.Error("incomplete peer accepted")
	}
}

func TestRejectsZeroKey(t *testing.T) {
	zero := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	if _, err := PublicKey(zero); err == nil {
		t.Fatal("all-zero private key accepted")
	}
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	k.Preshared = zero
	if err := k.Validate(); err == nil {
		t.Fatal("all-zero preshared key accepted")
	}
}
