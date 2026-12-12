package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/benascode/proxmox-homelab-services/go/internal/config"
	"github.com/benascode/proxmox-homelab-services/go/internal/pve"

	"go.yaml.in/yaml/v3"
)

func TestParseSources(t *testing.T) {
	got, err := parseSources("198.51.100.0/24, 203.0.113.7\n192.0.2.0/28")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"198.51.100.0/24", "203.0.113.7/32", "192.0.2.0/28"}
	for i, p := range got {
		if p.String() != want[i] {
			t.Errorf("%d: %s, want %s", i, p, want[i])
		}
	}
	if got, err := parseSources(""); err != nil || len(got) != 0 {
		t.Errorf("empty: %v %v", got, err)
	}
	for _, bad := range []string{"0.0.0.0/0", "198.51.100.1/24", "x", "2001:db8::/32"} {
		if _, err := parseSources(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func repoInfra(t *testing.T) *config.Infrastructure {
	t.Helper()
	infra, err := config.Load(filepath.Join("..", "..", "..", "config", "infrastructure.yml"))
	if err != nil {
		t.Fatal(err)
	}
	return infra
}

func TestHardenPlan(t *testing.T) {
	p, err := newHardenPlan(repoInfra(t), "198.51.100.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if p.vpn.String() != "10.10.30.0/24" || p.gateway.String() != "10.10.10.1" || p.bridge != "vmbr1" || p.runner.String() != "10.10.10.11" {
		t.Fatalf("plan: %+v", p)
	}
	for ip, want := range map[string]bool{"10.10.30.2": true, "198.51.100.9": true, "203.0.113.1": false, "10.10.10.100": false} {
		if got := p.allowed(netip.MustParseAddr(ip)); got != want {
			t.Errorf("allowed(%s) = %v", ip, got)
		}
	}
	files := map[string]string{}
	for _, f := range p.files {
		files[f.path] = f.content
	}
	for path, want := range map[string]string{
		"/etc/ssh/sshd_config.d/01-pvelab-hardening.conf":  "PasswordAuthentication no\n",
		"/etc/systemd/system/pvelab-vpn-route.service":     "ip route replace 10.10.30.0/24 via 10.10.10.1 dev vmbr1\n",
		"/etc/fail2ban/jail.d/pvelab.conf":                 "ignoreip = 127.0.0.1/8 ::1 10.10.10.11\n",
		"/etc/apt/apt.conf.d/52pvelab-unattended-upgrades": "label=Debian-Security",
		"/etc/sysctl.d/90-pvelab-hardening.conf":           "net.ipv4.conf.all.accept_redirects = 0\n",
	} {
		if !strings.Contains(files[path], want) {
			t.Errorf("%s: missing %q", path, want)
		}
	}
	sets := p.ipsets()
	if sets[ipsetManagement][0].String() != "10.10.30.0/24" || sets[ipsetRunner][0].String() != "10.10.10.11/32" || len(sets[ipsetAdmin]) != 1 {
		t.Fatalf("ipsets: %v", sets)
	}

	noWG := repoInfra(t)
	noWG.OPNsense.WireGuard = config.WireGuard{}
	if _, err := newHardenPlan(noWG, ""); err == nil {
		t.Error("plan without VPN accepted")
	}
}

// fwFake is a Proxmox API with firewall ipsets and node rules.
type fwFake struct {
	sets    map[string][]string
	rules   []map[string]any
	calls   []string
	opts    map[string]map[string]any // options path -> values
	aliases map[string]string
}

func (f *fwFake) Name() string { return "fake" }
func (f *fwFake) Do(_ context.Context, method, path string, params url.Values, out any) error {
	f.calls = append(f.calls, method+" "+path)
	answer := func(v any) error {
		if out == nil {
			return nil
		}
		b, _ := json.Marshal(v)
		return json.Unmarshal(b, out)
	}
	switch {
	case method == "GET" && path == "/cluster/firewall/ipset":
		var l []map[string]string
		for n := range f.sets {
			l = append(l, map[string]string{"name": n})
		}
		return answer(l)
	case method == "POST" && path == "/cluster/firewall/ipset":
		f.sets[params.Get("name")] = nil
	case strings.HasPrefix(path, "/cluster/firewall/ipset/"):
		rest := strings.Split(strings.TrimPrefix(path, "/cluster/firewall/ipset/"), "/")
		switch method {
		case "GET":
			var l []map[string]string
			for _, c := range f.sets[rest[0]] {
				l = append(l, map[string]string{"cidr": c})
			}
			return answer(l)
		case "POST":
			f.sets[rest[0]] = append(f.sets[rest[0]], params.Get("cidr"))
		case "DELETE":
			c, _ := url.PathUnescape(rest[1])
			var keep []string
			for _, x := range f.sets[rest[0]] {
				if x != c {
					keep = append(keep, x)
				}
			}
			f.sets[rest[0]] = keep
		}
	case path == "/nodes/n1/firewall/rules":
		switch method {
		case "GET":
			for i := range f.rules {
				f.rules[i]["pos"] = i
			}
			return answer(f.rules)
		case "POST":
			en, _ := strconv.Atoi(params.Get("enable"))
			r := map[string]any{"type": params.Get("type"), "action": params.Get("action"), "source": params.Get("source"),
				"proto": params.Get("proto"), "dport": params.Get("dport"), "comment": params.Get("comment"), "enable": en}
			// Like Proxmox: a new rule always goes to position 0 (pos is
			// accepted but ignored).
			f.rules = slices.Insert(f.rules, 0, r)
		}
	case strings.HasSuffix(path, "/firewall/options"):
		if f.opts == nil {
			f.opts = map[string]map[string]any{}
		}
		if method == "GET" {
			return answer(f.opts[path])
		}
		if f.opts[path] == nil {
			f.opts[path] = map[string]any{}
		}
		for k := range params {
			v, err := strconv.Atoi(params.Get(k))
			if err != nil {
				f.opts[path][k] = params.Get(k)
			} else {
				f.opts[path][k] = v
			}
		}
	case strings.HasPrefix(path, "/cluster/firewall/aliases"):
		if f.aliases == nil {
			f.aliases = map[string]string{}
		}
		name := strings.TrimPrefix(strings.TrimPrefix(path, "/cluster/firewall/aliases"), "/")
		switch method {
		case "GET":
			c, ok := f.aliases[name]
			if !ok {
				return &pve.APIError{Status: 404, Message: "no such alias"}
			}
			return answer(map[string]string{"cidr": c})
		case "POST":
			f.aliases[params.Get("name")] = params.Get("cidr")
		case "PUT":
			f.aliases[name] = params.Get("cidr")
		}
	case method == "PUT" && strings.HasPrefix(path, "/nodes/n1/firewall/rules/"):
		pos, _ := strconv.Atoi(strings.TrimPrefix(path, "/nodes/n1/firewall/rules/"))
		if en := params.Get("enable"); en != "" {
			f.rules[pos]["enable"], _ = strconv.Atoi(en)
		}
	case method == "DELETE" && strings.HasPrefix(path, "/nodes/n1/firewall/rules/"):
		pos, _ := strconv.Atoi(strings.TrimPrefix(path, "/nodes/n1/firewall/rules/"))
		f.rules = append(f.rules[:pos], f.rules[pos+1:]...)
	}
	return nil
}

func TestSyncIPSetAndRules(t *testing.T) {
	f := &fwFake{
		sets:  map[string][]string{"pvelab-admin": {"203.0.113.0/24", "198.51.100.0/24"}},
		rules: []map[string]any{{"type": "in", "action": "ACCEPT", "comment": "[pvelab] old", "source": "x", "proto": "tcp", "dport": "22"}, {"type": "in", "action": "DROP", "comment": "manual"}},
	}
	api := pve.NewClient(f, nil, nil)
	ctx := t.Context()
	want := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("192.0.2.7/32")}
	if err := syncIPSet(ctx, api, "pvelab-admin", want); err != nil {
		t.Fatal(err)
	}
	if err := syncIPSet(ctx, api, "pvelab-runner", []netip.Prefix{netip.MustParsePrefix("10.10.10.11/32")}); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(f.sets["pvelab-admin"], ",")
	if got != "198.51.100.0/24,192.0.2.7" || strings.Join(f.sets["pvelab-runner"], ",") != "10.10.10.11" {
		t.Fatalf("ipsets: %v", f.sets)
	}

	p, err := newHardenPlan(repoInfra(t), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := syncRules(ctx, api, "n1", p.rules()); err != nil {
		t.Fatal(err)
	}
	var comments []string
	for _, r := range f.rules {
		comments = append(comments, r["comment"].(string))
	}
	var wantComments []string
	for _, r := range p.rules() {
		wantComments = append(wantComments, r.comment)
	}
	wantComments = append(wantComments, "manual")
	if !reflect.DeepEqual(comments, wantComments) {
		t.Fatalf("rules: %v", comments)
	}
	// The managed DROP closes SSH and the web UI before any other rule;
	// it has no source (any).
	last := f.rules[len(p.rules())-1]
	if last["action"] != "DROP" || last["source"] != "" || last["dport"] != "22,8006" || last["enable"] != 1 {
		t.Fatalf("closing rule: %v", last)
	}
	// A second run changes nothing.
	f.calls = nil
	if err := syncRules(ctx, api, "n1", p.rules()); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 1 {
		t.Fatalf("second run: %v", f.calls)
	}
}

func TestAPICertHelpers(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2),
		Subject:  pkix.Name{OrganizationalUnit: []string{"PVE Cluster Node"}, Organization: []string{"Proxmox Virtual Environment"}, CommonName: "pve.example.internal"},
		DNSNames: []string{"pve", "localhost"}, IPAddresses: []net.IP{net.ParseIP("192.0.2.10")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cur, err := parsePEMCert(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	lan := netip.MustParseAddr("10.10.10.10")
	if apiCertCovers(cur, lan, time.Now()) || !apiCertCovers(cur, netip.MustParseAddr("192.0.2.10"), time.Now()) {
		t.Error("covers")
	}
	// Expiring soon: renew.
	if apiCertCovers(cur, netip.MustParseAddr("192.0.2.10"), time.Now().Add(340*24*time.Hour)) {
		t.Error("expiring certificate counted as valid")
	}
	subj, err := opensslSubject(cur)
	if err != nil || subj != "/O=Proxmox Virtual Environment/OU=PVE Cluster Node/CN=pve.example.internal" {
		t.Errorf("subject %q %v", subj, err)
	}
	ext := apiCertExtensions(cur, lan)
	if !strings.Contains(ext, "subjectAltName=DNS:pve,DNS:localhost,IP:192.0.2.10,IP:10.10.10.10\n") ||
		!strings.Contains(ext, "CA:FALSE") || !strings.Contains(ext, "serverAuth") {
		t.Errorf("extensions %q", ext)
	}
	if strings.Count(apiCertExtensions(cur, netip.MustParseAddr("192.0.2.10")), "192.0.2.10") != 1 {
		t.Error("duplicate address")
	}
	weird := *cur
	weird.Subject = pkix.Name{CommonName: "a/b+c"}
	weird.Subject.Names = []pkix.AttributeTypeAndValue{{Type: []int{2, 5, 4, 3}, Value: "a/b+c"}}
	if subj, _ := opensslSubject(&weird); subj != `/CN=a\/b\+c` {
		t.Errorf("escaped subject %q", subj)
	}
}

func TestHostDiffs(t *testing.T) {
	p, err := newHardenPlan(repoInfra(t), "198.51.100.0/24")
	if err != nil {
		t.Fatal(err)
	}
	f := &fwFake{sets: map[string][]string{}}
	api := pve.NewClient(f, nil, nil)
	ctx := t.Context()
	// Fresh host: everything differs.
	diffs, err := hostDiffs(ctx, api, "n1", p, true)
	if err != nil || len(diffs) < 5 {
		t.Fatalf("fresh host: %v %v", diffs, err)
	}
	// State after harden (what applyFirewall writes).
	if err := syncAlias(ctx, api, aliasLocalNetwork, p.localNetwork()); err != nil {
		t.Fatal(err)
	}
	if err := syncAlias(ctx, api, aliasLocalNetwork, p.localNetwork()); err != nil || f.aliases[aliasLocalNetwork] != "10.10.10.10" {
		t.Fatalf("alias %v %v", f.aliases, err)
	}
	for name, want := range p.ipsets() {
		if err := syncIPSet(ctx, api, name, want); err != nil {
			t.Fatal(err)
		}
	}
	if err := syncRules(ctx, api, "n1", p.rules()); err != nil {
		t.Fatal(err)
	}
	_ = api.Put(ctx, "/nodes/n1/firewall/options", url.Values{"enable": {"1"}, "tcpflags": {"1"}, "nosmurfs": {"1"}})
	_ = api.Put(ctx, "/cluster/firewall/options", url.Values{"enable": {"1"}, "policy_in": {"DROP"}, "policy_out": {"ACCEPT"}})
	if diffs, err := hostDiffs(ctx, api, "n1", p, true); err != nil || len(diffs) != 0 {
		t.Fatalf("hardened host: %v %v", diffs, err)
	}
	// A managed rule with an extra restriction differs.
	f.rules[1]["dest"] = "192.0.2.1"
	if diffs, _ := hostDiffs(ctx, api, "n1", p, true); len(diffs) != 1 || !strings.Contains(diffs[0], "rules") {
		t.Fatalf("extra destination: %v", diffs)
	}
	delete(f.rules[1], "dest")
	// A disabled rule and a stale break-glass entry are found.
	f.rules[0]["enable"] = 0
	diffs, _ = hostDiffs(ctx, api, "n1", p, true)
	if len(diffs) != 1 || !strings.Contains(diffs[0], "rules") {
		t.Fatalf("disabled rule: %v", diffs)
	}
	f.rules[0]["enable"] = 1
	empty, _ := newHardenPlan(repoInfra(t), "")
	diffs, _ = hostDiffs(ctx, api, "n1", empty, true)
	if len(diffs) != 1 || !strings.Contains(diffs[0], ipsetAdmin) {
		t.Fatalf("stale break-glass entry: %v", diffs)
	}
	// Without the variable the break-glass set is not compared.
	if diffs, _ = hostDiffs(ctx, api, "n1", empty, false); len(diffs) != 0 {
		t.Fatalf("unset variable: %v", diffs)
	}
}

func TestTofuReplace(t *testing.T) {
	var out bytes.Buffer
	a := &app{out: &out, errOut: io.Discard, infra: repoInfra(t)}
	cmd := a.tofuReplaceCommand()
	cmd.SetArgs([]string{"--group", "k8s"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `-replace=proxmox_virtual_environment_vm.vm["`) {
		t.Fatalf("got %q", out.String())
	}
	out.Reset()
	if err := a.tofuExcludeCommand().Execute(); err != nil {
		t.Fatal(err)
	}
	want := "-exclude=proxmox_virtual_environment_container.ct[\"loki_01\"]\n" +
		"-exclude=proxmox_virtual_environment_container.ct[\"mimir_01\"]\n" +
		"-exclude=proxmox_virtual_environment_container.ct[\"vault_01\"]\n"
	if out.String() != want {
		t.Fatalf("got %q", out.String())
	}
}

func TestTeardownPreflight(t *testing.T) {
	infra := repoInfra(t)
	f := &fwFake{sets: map[string][]string{}}
	api := pve.NewClient(f, nil, nil)
	ctx := t.Context()
	if err := teardownPreflight(ctx, api, infra, "10.10.10.10", "n1"); err == nil {
		t.Error("teardown over the LAN address allowed")
	}
	// Firewall off: fine from the public address.
	if err := teardownPreflight(ctx, api, infra, "192.0.2.5", "n1"); err != nil {
		t.Fatal(err)
	}
	_ = api.Put(ctx, "/cluster/firewall/options", url.Values{"enable": {"1"}})
	// Firewall on but without the managed rules: the host's own setup.
	if err := teardownPreflight(ctx, api, infra, "192.0.2.5", "n1"); err != nil {
		t.Fatal(err)
	}
	p, _ := newHardenPlan(infra, "")
	if err := syncRules(ctx, api, "n1", p.rules()); err != nil {
		t.Fatal(err)
	}
	if err := teardownPreflight(ctx, api, infra, "192.0.2.5", "n1"); err == nil {
		t.Error("VPN-only firewall not detected")
	}
	f.sets[ipsetAdmin] = []string{"198.51.100.0/24"}
	if err := teardownPreflight(ctx, api, infra, "192.0.2.5", "n1"); err != nil {
		t.Fatal(err)
	}
}

func TestTLSTrustError(t *testing.T) {
	for err, want := range map[error]bool{
		&pve.APIError{Status: 500, Message: "connection test failed: SSL connect attempt failed error:0A000086:SSL routines::certificate verify failed"}: true,
		&pve.APIError{Status: 400, Message: "parameter verification failed: otel-verify-ssl: certificate verify failed"}:                                 false,
		&pve.APIError{Status: 500, Message: "connection refused"}:                                                                                        false,
		errors.New("tls: failed to verify certificate: x509: certificate signed by unknown authority"):                                                   false,
	} {
		if got := tlsTrustError(err); got != want {
			t.Errorf("%v: got %v", err, got)
		}
	}
}

func TestIPSetEntryExcluded(t *testing.T) {
	for v, want := range map[any]bool{nil: false, float64(0): false, float64(1): true, "1": true, false: false} {
		if got := (ipsetEntry{NoMatch: v}).excluded(); got != want {
			t.Errorf("nomatch %v: got %v", v, got)
		}
	}
}

// The metric server is registered on the port the gateway listens on.
func TestGatewayOTLPPortMatchesRole(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "ansible", "roles", "alloy_gateway", "defaults", "main.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var vars map[string]any
	if err := yaml.Unmarshal(raw, &vars); err != nil {
		t.Fatal(err)
	}
	if vars["alloy_gateway_otlp_http_port"] != gatewayOTLPPort {
		t.Fatalf("alloy_gateway_otlp_http_port = %v, pvelabctl registers %d", vars["alloy_gateway_otlp_http_port"], gatewayOTLPPort)
	}
}
