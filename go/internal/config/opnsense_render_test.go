package config

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/bcrypt"

	"github.com/benascode/proxmox-homelab-services/go/internal/opnsense"
	"github.com/benascode/proxmox-homelab-services/go/internal/wg"
)

// Fixed WireGuard keys (RFC 7748 test keys and a random preshared key).
var testWG = wg.Keys{
	Server:    "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=",
	Peer:      "XasIfmJKikt54X+Lg4AO5m87sSkmGLb9HC+LJ/+I4Os=",
	Preshared: "0u+BQUbKIHl0+V4RFh8KzfDrwEOgdqKtAwHq2rV0Ul4=",
}

func testValues() OPNsenseValues {
	return OPNsenseValues{
		WANAddress: "203.0.113.10", WANPrefix: 26, WANGateway: "203.0.113.1", RootPassword: "correct horse battery",
		APIKey: "testkeyAAAAAAAAAAAAAAAAAAAAAAAA", APISecret: "test secret with at least 32 characters",
		WireGuard: testWG,
	}
}

// allPlaceholders lists every placeholder of the renderer once.
const allPlaceholders = "@WAN_ADDRESS@@WAN_PREFIX@@WAN_GATEWAY@@ROOT_PASSWORD_HASH@@WEBGUI_CRT@@WEBGUI_PRV@@API_KEY@@API_SECRET_HASH@" +
	"@PVELAB_PASSWORD_HASH@@WG_SERVER_PRIVKEY@@WG_SERVER_PUBKEY@@WG_PEER_PUBKEY@@WG_PRESHARED_KEY@" +
	"@HOSTNAME@@DOMAIN@@LAN_ADDRESS@@LAN_PREFIX@@DMZ_ADDRESS@@DMZ_PREFIX@@WG_PORT@@WG_NETWORK@@WG_SERVER_TUNNEL@" +
	"@WG_PEER_TUNNEL@@ADMIN_DESKTOP@@RUNNER_LAN@@ALLOY_GATEWAY@@WEB_SERVER@@WG_ROUTES@"

func repoInfra(t *testing.T) *Infrastructure {
	t.Helper()
	infra, err := Load(filepath.Join("..", "..", "..", "config", "infrastructure.yml"))
	if err != nil {
		t.Fatal(err)
	}
	return infra
}

func TestRenderRepositoryConfig(t *testing.T) {
	xml, err := os.ReadFile(filepath.Join("..", "..", "..", "config", "opnsense-config.xml"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := RenderOPNsense(xml, testValues(), repoInfra(t))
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

	// The API key belongs to pvelab (limited privileges), not to root.
	users := regexp.MustCompile(`(?s)<user uuid="[^"]+">(.*?)</user>`).FindAllStringSubmatch(s, -1)
	if len(users) != 2 || !strings.Contains(users[0][1], "<name>root</name>") || !strings.Contains(users[0][1], "<apikeys/>") {
		t.Fatalf("root must have no API key: %d users", len(users))
	}
	pvelab := users[1][1]
	if !strings.Contains(pvelab, "<name>pvelab</name>") || !strings.Contains(pvelab, "<key>testkeyAAAAAAAAAAAAAAAAAAAAAAAA</key>") ||
		strings.Contains(pvelab, "page-all") || strings.Contains(pvelab, "<group>") {
		t.Fatal("API user pvelab missing or privileged")
	}
	if !strings.Contains(pvelab, "<password>$2y$11$") {
		t.Fatal("API user without (unusable) password hash")
	}

	// WireGuard: server private key and the derived public keys.
	serverPub, _ := wg.PublicKey(testWG.Server)
	peerPub, _ := wg.PublicKey(testWG.Peer)
	for _, want := range []string{
		"<privkey>" + testWG.Server + "</privkey>", "<pubkey>" + serverPub + "</pubkey>",
		"<pubkey>" + peerPub + "</pubkey>", "<psk>" + testWG.Preshared + "</psk>",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("WireGuard: missing %s", want)
		}
	}
	if strings.Contains(s, testWG.Peer) {
		t.Error("peer private key in the firewall config")
	}
}

func TestRenderRequiresAllPlaceholders(t *testing.T) {
	xml := []byte(strings.Replace(allPlaceholders, "@WEBGUI_PRV@", "", 1))
	if _, err := RenderOPNsense(xml, testValues(), repoInfra(t)); err == nil || !strings.Contains(err.Error(), "@WEBGUI_PRV@") {
		t.Fatalf("got %v", err)
	}
}

func TestRenderRejectsLeftovers(t *testing.T) {
	if _, err := RenderOPNsense([]byte("<x>@SOMETHING_ELSE@</x>"+allPlaceholders), testValues(), repoInfra(t)); err == nil || !strings.Contains(err.Error(), "@SOMETHING_ELSE@") {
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
		"wireguard":       func(v *OPNsenseValues) { v.WireGuard.Preshared = "" },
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
	t.Setenv(wg.EnvServerKey, testWG.Server)
	t.Setenv(wg.EnvPeerKey, testWG.Peer)
	t.Setenv(wg.EnvPresharedKey, testWG.Preshared)
	v, err := OPNsenseValuesFromEnv()
	if err != nil || v.WANPrefix != 24 {
		t.Fatalf("%+v %v", v, err)
	}
	t.Setenv(EnvOPNsenseWANPrefix, "abc")
	if _, err := OPNsenseValuesFromEnv(); err == nil {
		t.Fatal("bad prefix accepted")
	}
}

// The network values of the rendered config come from the declaration:
// interfaces, WireGuard and the guests the firewall rules name.
func TestRenderedNetworkMatchesDeclaration(t *testing.T) {
	xml, err := os.ReadFile(filepath.Join("..", "..", "..", "config", "opnsense-config.xml"))
	if err != nil {
		t.Fatal(err)
	}
	infra := repoInfra(t)
	out, err := RenderOPNsense(xml, testValues(), infra)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	// The first guest of the group by declaration key, as the renderer
	// picks it.
	inGroup := func(group string) string {
		a, err := infra.GuestAddressInGroup(group)
		if err != nil {
			t.Fatal(err)
		}
		return a.Addr().String()
	}
	topo, err := infra.Topology()
	if err != nil {
		t.Fatal(err)
	}
	n, server, peer, routes, _ := infra.OPNsense.WireGuard.Parsed()
	if !strings.Contains(s, "<content>"+joinPrefixes(routes, "\n")+"</content>") || !strings.Contains(s, "<destination_net>VPNRoutes</destination_net>") {
		t.Error("the VPN pass rule must be limited to the declared routes")
	}
	for _, want := range []string{
		"<hostname>" + topo.Hostname + "</hostname>", "<domain>" + topo.Domain + "</domain>",
		fmt.Sprintf("<ipaddr>%s</ipaddr>\n      <subnet>%d</subnet>", topo.LAN.Addr(), topo.LAN.Bits()),
		fmt.Sprintf("<ipaddr>%s</ipaddr>\n      <subnet>%d</subnet>", topo.DMZ.Addr(), topo.DMZ.Bits()),
		fmt.Sprintf("<tunneladdress>%s/%d</tunneladdress>", server, n.Bits()),
		fmt.Sprintf("<tunneladdress>%s/32</tunneladdress>", peer),
		fmt.Sprintf("<port>%d</port>", infra.OPNsense.WireGuard.Port),
		fmt.Sprintf("<source_net>%s</source_net>", n),
		fmt.Sprintf("<destination_port>%d</destination_port>", infra.OPNsense.WireGuard.Port),
		"<target>" + inGroup("webservers") + "</target>",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("rendered config: missing %s", want)
		}
	}
	rule := func(descr string) string {
		m := regexp.MustCompile(`(?s)<rule uuid="[^"]+">((?:[^<]|<[^/]|</[^r]|</r[^u])*?)<description>` + regexp.QuoteMeta(descr) + `</description>`).FindStringSubmatch(s)
		if m == nil {
			t.Fatalf("rule %q missing", descr)
		}
		return m[1]
	}
	for descr, src := range map[string]string{
		"LAN admin desktop to firewall GUI":                            inGroup("clients"),
		"LAN runner to firewall API":                                   topo.Runner.String(),
		"LAN Alloy gateway probe to firewall GUI (certificate expiry)": inGroup("alloy_gateway"),
	} {
		if !strings.Contains(rule(descr), "<source_net>"+src+"</source_net>") {
			t.Errorf("%s: source must be %s", descr, src)
		}
	}
	// The VPN may not reach the GUI and SSH, except the admin peer.
	vpnGUI := rule("VPN block firewall GUI (except the admin peer)")
	if !strings.Contains(vpnGUI, "<source_net>"+peer.String()+"/32</source_net>") || !strings.Contains(vpnGUI, "<source_not>1</source_not>") ||
		!strings.Contains(vpnGUI, "<action>block</action>") {
		t.Errorf("VPN GUI rule must block everyone but %s", peer)
	}
	// The agent ports of the firewall match the ports the gateway listens
	// on (Ansible group_vars).
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "ansible", "inventory", "group_vars", "all.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var vars map[string]any
	if err := yaml.Unmarshal(raw, &vars); err != nil {
		t.Fatal(err)
	}
	for descr, key := range map[string]string{
		"DMZ Alloy agents logs to gateway":    "alloy_gateway_logs_port",
		"DMZ Alloy agents metrics to gateway": "alloy_gateway_metrics_port",
	} {
		port, ok := vars[key].(int)
		if !ok {
			t.Fatalf("group_vars: %s is not a number: %v", key, vars[key])
		}
		r := rule(descr)
		if !strings.Contains(r, "<destination_net>"+inGroup("alloy_gateway")+"</destination_net>") {
			t.Errorf("%s: destination must be the gateway", descr)
		}
		if !strings.Contains(r, fmt.Sprintf("<destination_port>%d</destination_port>", port)) {
			t.Errorf("%s: destination port must be %s (%d)", descr, key, port)
		}
	}
}

// The lab has no DHCP: neither dnsmasq (with router advertisements and its
// automatic DHCP rules) nor Kea run, and no interface asks for an address.
func TestOPNsenseConfigWithoutDHCP(t *testing.T) {
	xml, err := os.ReadFile(filepath.Join("..", "..", "..", "config", "opnsense-config.xml"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(xml)
	dnsmasq := regexp.MustCompile(`(?s)<dnsmasq [^>]*>\s*<enable>([01])</enable>.*?<default_fw_rules>([01])</default_fw_rules>.*?<enable_ra>([01])</enable_ra>`).FindStringSubmatch(s)
	if dnsmasq == nil || dnsmasq[1] != "0" || dnsmasq[2] != "0" || dnsmasq[3] != "0" {
		t.Errorf("dnsmasq must be off (enable, default_fw_rules, enable_ra): %v", dnsmasq)
	}
	for _, kea := range []string{"dhcp4", "dhcp6"} {
		m := regexp.MustCompile(`(?s)<` + kea + ` [^>]*>.*?</` + kea + `>`).FindString(s)
		if m == "" || strings.Contains(m, "<enabled>1</enabled>") {
			t.Errorf("Kea %s must be present and off", kea)
		}
	}
	if regexp.MustCompile(`<ipaddr(v6)?>(dhcp|dhcp6)</ipaddr`).MatchString(s) {
		t.Error("an interface uses DHCP")
	}
}
