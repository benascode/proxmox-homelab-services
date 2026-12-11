package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/benascode/proxmox-homelab-services/go/internal/config"
	"github.com/benascode/proxmox-homelab-services/go/internal/pve"
)

func TestVersionLess(t *testing.T) {
	ordered := []string{"13.1-1", "13.6-1", "13.10-1", "26.1", "26.7"}
	for i := 1; i < len(ordered); i++ {
		if !versionLess(ordered[i-1], ordered[i]) || versionLess(ordered[i], ordered[i-1]) {
			t.Errorf("expected %s < %s", ordered[i-1], ordered[i])
		}
	}
}

func TestLatestAppliance(t *testing.T) {
	apps := []pve.Appliance{
		{Template: "debian-13-standard_13.6-1_arm64.tar.zst", Section: "system"},
		{Template: "debian-13-standard_13.10-1_amd64.tar.zst", Section: "system"},
		{Template: "debian-13-standard_13.9-1_amd64.tar.zst", Section: "system"},
		{Template: "debian-13-turnkey-core_19.0.5_amd64.tar.gz", Section: "turnkeylinux"},
	}
	if got := latestAppliance(apps, "debian-13-standard"); got != "debian-13-standard_13.10-1_amd64.tar.zst" {
		t.Fatalf("got %s", got)
	}
	if got := latestAppliance(apps[:1], "debian-13-standard"); got != "" {
		t.Fatalf("arm64 must not be picked, got %s", got)
	}
}

func TestResolveOPNsense(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/releases/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`<a href="25.7/">25.7/</a><a href="26.1/">26.1/</a><a href="26.7/">26.7/</a><a href="mirror/">`))
	})
	mux.HandleFunc("/releases/26.7/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`<a href="OPNsense-26.7-nano-amd64.img.bz2">x</a>` +
			`<a href="OPNsense-26.7-dvd-amd64.iso.bz2">y</a>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	got, err := resolveOPNsense(context.Background(), srv.URL+"/releases/", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if want := srv.URL + "/releases/26.7/OPNsense-26.7-nano-amd64.img.bz2"; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestPrefixWriter(t *testing.T) {
	var b strings.Builder
	w := &prefixWriter{w: &b}
	_, _ = w.Write([]byte("one\ntw"))
	_, _ = w.Write([]byte("o\n"))
	if got, want := b.String(), "      | one\n      | two\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestCommandTree(t *testing.T) {
	a := &app{}
	root := a.rootCommand()
	for _, path := range [][]string{
		{"pve", "user"}, {"pve", "bridges"}, {"pve", "vm-template"}, {"pve", "lxc-template"},
		{"pve", "opnsense"}, {"pve", "opnsense-eject"}, {"pve", "state-db"}, {"pve", "backup-job"}, {"pve", "runner-register"}, {"pve", "runner-ca"}, {"pve", "runner"}, {"pve", "teardown"}, {"pve", "setup"}, {"pve", "ssh-key"},
		{"infra", "sync"}, {"metrics", "register"}, {"ci", "mask-nodes"}, {"tools", "install"},
	} {
		if c, _, err := root.Find(path); err != nil || c.Name() != path[len(path)-1] {
			t.Errorf("command %v missing", path)
		}
	}
}

func TestTeardownGuests(t *testing.T) {
	infra := &config.Infrastructure{
		Runner:          config.Runner{VMID: 10011, Hostname: "runner"},
		OPNsense:        config.OPNsense{VMID: 999, Name: "opnsense"},
		Templates:       config.Templates{VMName: "debian13-template"},
		Containers:      map[string]config.Container{"a": {VMID: 10101, Hostname: "mimir-lxc"}},
		VirtualMachines: map[string]config.VM{"vm": {VMID: 10100, Hostname: "debian-vm"}},
	}
	guests := []pve.Guest{
		{VMID: 100, Name: "debian13-template", Node: "n1", Type: "qemu", Template: 1},
		{VMID: 10100, Name: "debian-vm", Node: "n1", Type: "qemu"},
		{VMID: 10101, Name: "someone-else", Node: "n1", Type: "lxc"},
		{VMID: 999, Name: "opnsense", Node: "n2", Type: "qemu"},
		{VMID: 10011, Name: "runner", Node: "n1", Type: "lxc"},
		{VMID: 4242, Name: "unrelated", Node: "n1", Type: "qemu"},
	}
	var warned []string
	got := teardownGuests(infra, "n1", guests, func(f string, _ ...any) { warned = append(warned, f) })
	var ids []int
	for _, g := range got {
		ids = append(ids, g.VMID)
	}
	if len(ids) != 3 || ids[0] != 10100 || ids[1] != 10011 || ids[2] != 100 {
		t.Fatalf("got %v, want [10100 10011 100] (template last, other node and name mismatch skipped)", ids)
	}
	if len(warned) != 1 {
		t.Fatalf("expected one warning for the name mismatch, got %v", warned)
	}
}

func TestGatewayAddress(t *testing.T) {
	infra := &config.Infrastructure{
		Containers: map[string]config.Container{
			"gw":    {IPAddress: "10.0.0.2/24", Groups: []string{"alloy_gateway"}},
			"mimir": {IPAddress: "10.0.0.3/24", Groups: []string{"mimir"}},
		},
		VirtualMachines: map[string]config.VM{"vm": {IPAddress: "10.0.0.4/24", Groups: []string{"clients"}}},
	}
	if addr, err := gatewayAddress(infra, ""); err != nil || addr != "10.0.0.2/24" {
		t.Fatalf("by group: %q %v", addr, err)
	}
	if addr, err := gatewayAddress(infra, "vm"); err != nil || addr != "10.0.0.4/24" {
		t.Fatalf("by key: %q %v", addr, err)
	}
	if _, err := gatewayAddress(infra, "nope"); err == nil {
		t.Fatal("unknown key must fail")
	}
	infra.VirtualMachines["vm"] = config.VM{IPAddress: "10.0.0.4/24", Groups: []string{"alloy_gateway"}}
	if _, err := gatewayAddress(infra, ""); err == nil {
		t.Fatal("a container and a VM in the group must fail")
	}
}

func TestShellCompletion(t *testing.T) {
	for args, want := range map[string]string{
		"__complete pve ":             "setup",
		"__complete --transport ":     "ssh",
		"__complete pve runner --ci ": "gitlab",
		"__complete completion ":      "powershell",
	} {
		var out bytes.Buffer
		root := (&app{out: io.Discard, errOut: io.Discard, in: strings.NewReader("")}).rootCommand()
		root.SetOut(&out)
		root.SetArgs(strings.Split(args, " "))
		if err := root.Execute(); err != nil {
			t.Fatalf("%s: %v", args, err)
		}
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q: want %q in %q", args, want, out.String())
		}
	}
}

func TestOwnBridge(t *testing.T) {
	if !ownBridge(pve.NetworkIface{Comments: bridgeComment("LAN") + "\n"}) {
		t.Error("created bridge not recognised")
	}
	for _, c := range []string{"", "LAN", "pvelab"} {
		if ownBridge(pve.NetworkIface{Comments: c}) {
			t.Errorf("comment %q must not count as own bridge", c)
		}
	}
}

func TestBackupJobNeedsStorage(t *testing.T) {
	// Self-contained: no backup section and no host, so the command can
	// never reach a real Proxmox host.
	t.Setenv("PVE_HOST", "")
	data, err := os.ReadFile("../../../config/infrastructure.yml")
	if err != nil {
		t.Fatal(err)
	}
	decl := regexp.MustCompile(`(?m)^backup:\n(?:[ #].*\n|\n)*?(?:^\S)`).ReplaceAllStringFunc(string(data), func(m string) string { return m[len(m)-1:] })
	if strings.Contains(decl, "\nbackup:") {
		t.Fatal("backup section not removed")
	}
	p := filepath.Join(t.TempDir(), "infrastructure.yml")
	if err := os.WriteFile(p, []byte(decl), 0o600); err != nil {
		t.Fatal(err)
	}
	root := (&app{out: io.Discard, errOut: io.Discard, in: strings.NewReader("")}).rootCommand()
	root.SetArgs([]string{"--config", p, "pve", "backup-job"})
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "backup.storage") {
		t.Fatalf("want backup.storage error, got %v", err)
	}
}

func TestCIMaskNodes(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api2/json/nodes" || r.Header.Get("Authorization") != "PVEAPIToken=u@pve!t=s" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"node":"pve-a"},{"node":"pve-b"}]}`))
	}))
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	t.Setenv("PM_API_URL", srv.URL+"/api2/json")
	t.Setenv("PM_API_TOKEN_ID", "u@pve!t")
	t.Setenv("PM_API_TOKEN_SECRET", "s")
	t.Setenv("PVE_FINGERPRINT", hex.EncodeToString(sum[:]))
	var out bytes.Buffer
	a := &app{out: &out, errOut: io.Discard}
	root := a.rootCommand()
	root.SetArgs([]string{"ci", "mask-nodes"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if got, want := out.String(), "::add-mask::pve-a\n::add-mask::pve-b\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestWebGUICertCurrent(t *testing.T) {
	now := time.Now()
	leaf := &x509.Certificate{NotAfter: now.Add(60 * 24 * time.Hour)}
	if err := webGUICertCurrent(false, leaf, nil, 30*24*time.Hour, now); err != nil {
		t.Fatalf("valid lab certificate: %v", err)
	}
	if err := webGUICertCurrent(true, leaf, nil, 30*24*time.Hour, now); err == nil {
		t.Fatal("initial certificate kept")
	}
	if err := webGUICertCurrent(false, leaf, nil, 90*24*time.Hour, now); err == nil {
		t.Fatal("expiring certificate kept")
	}
	if err := webGUICertCurrent(false, leaf, []string{"opnsense.home.arpa"}, 30*24*time.Hour, now); err == nil {
		t.Fatal("certificate without the declared name kept")
	}
}
