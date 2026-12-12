package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = `# header comment
proxmox:
  host: "192.0.2.1"
  target_node: "old-node"   # keep me
  lxc_storage: "local-lvm"
  vm_storage: "local-lvm"
  file_storage: "local"
network:
  bridges:
    - name: "vmbr1"
      address: "10.10.10.10/24"
templates:
  vm_name: "debian13-template"
  vm_image_url: "https://example.invalid/debian.qcow2"
  lxc_prefix: "debian-13-standard"
opnsense:
  vmid: 999
  config: "opnsense-config.xml"
runner:
  vmid: 10011
  hostname: "runner"
  interfaces:
    - bridge: "vmbr1"
      ip_address: "10.10.10.11/24"
containers:
  a:
    vmid: 1
    template: "local:vztmpl/debian-13-standard_13.1-1_amd64.tar.zst"
    ip_address: "10.10.10.101/24"
  b:
    vmid: 2
    template: local:vztmpl/debian-13-standard_13.1-1_amd64.tar.zst
    ip_address: "10.10.10.102/24"
  c:
    vmid: 5
    template: "local:vztmpl/alpine-3.22-default_20250617_amd64.tar.xz"
    ip_address: "10.10.10.105/24"
virtual_machines:
  vm:
    vmid: 3
    target_template: 100        # template id
    ip_address: "10.10.10.103/24"
`

func write(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "infrastructure.yml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadAndPaths(t *testing.T) {
	p := write(t, sample)
	infra, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(infra.Containers) != 3 {
		t.Fatalf("unexpected parse result: %+v", infra.Proxmox)
	}
	if got, want := infra.OPNsenseConfigPath(), filepath.Join(filepath.Dir(p), "opnsense-config.xml"); got != want {
		t.Fatalf("OPNsenseConfigPath = %s, want %s", got, want)
	}
}

func TestValidate(t *testing.T) {
	// The host may be empty (it comes from PVE_HOST); a bridge named vmbr0
	// may not.
	if _, err := Load(write(t, strings.Replace(sample, `host: "192.0.2.1"`, `host: ""`, 1))); err != nil {
		t.Fatalf("empty host rejected: %v", err)
	}
	bad := strings.Replace(sample, `name: "vmbr1"`, `name: "vmbr0"`, 1)
	_, err := Load(write(t, bad))
	if err == nil || !strings.Contains(err.Error(), "vmbr0") {
		t.Fatalf("expected validation errors, got %v", err)
	}
}

func TestValidateBackup(t *testing.T) {
	ok := sample + "\nbackup:\n  storage: nas\n  schedule: \"02:30\"\n  keep_daily: 7\n  keep_weekly: 4\n  vmids: [10011]\n"
	infra, err := Load(write(t, ok))
	if err != nil {
		t.Fatalf("valid backup rejected: %v", err)
	}
	if b := infra.Backup; b.Storage != "nas" || len(b.VMIDs) != 1 || b.KeepDaily != 7 {
		t.Fatalf("backup parsed as %+v", b)
	}
	bad := sample + "\nbackup:\n  storage: nas\n  keep_daily: 0\n"
	if _, err := Load(write(t, bad)); err == nil || !strings.Contains(err.Error(), "backup") {
		t.Fatalf("expected backup errors, got %v", err)
	}
}

func TestSyncKeepsComments(t *testing.T) {
	p := write(t, sample)
	infra, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := infra.SyncLXCTemplate("local:vztmpl/debian-13-standard_13.6-1_amd64.tar.zst", "debian-13-standard")
	if err != nil || len(ch) != 2 {
		t.Fatalf("SyncLXCTemplate = %+v, %v", ch, err)
	}
	ch, err = infra.SyncVMTemplate(4711)
	if err != nil || len(ch) != 1 {
		t.Fatalf("SyncVMTemplate = %+v, %v", ch, err)
	}
	data, _ := os.ReadFile(p)
	s := string(data)
	for _, want := range []string{
		"# header comment",
		`target_node: "old-node"   # keep me`, // unknown keys stay untouched
		`target_template: 4711        # template id`,
		`template: "local:vztmpl/debian-13-standard_13.6-1_amd64.tar.zst"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("file lacks %q:\n%s", want, s)
		}
	}
	if !strings.Contains(s, `template: "local:vztmpl/alpine-3.22-default_20250617_amd64.tar.xz"`) {
		t.Error("template of another family must not be changed")
	}
	if infra.VirtualMachines["vm"].TargetTemplate != 4711 || infra.Path() != p {
		t.Error("in-memory config not reloaded")
	}
	if _, err := os.Stat(p + ".tmp"); !os.IsNotExist(err) {
		t.Error("temporary file left behind")
	}
	// A second sync with the same value is a no-op.
	if ch, _ := infra.SyncVMTemplate(4711); len(ch) != 0 {
		t.Errorf("expected no changes, got %+v", ch)
	}
}

func TestSyncRejectsBadValues(t *testing.T) {
	infra, err := Load(write(t, sample))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := infra.SyncLXCTemplate("local:iso/x.iso", "debian-13-standard"); err == nil {
		t.Error("expected error for non-template volume")
	}
	if _, err := infra.SyncVMTemplate(0); err == nil {
		t.Error("expected error for VMID 0")
	}
	if _, err := infra.SyncVMTemplate(-1); err == nil {
		t.Error("expected error for empty node")
	}
}

func TestOPNsenseConfigPrefersFile(t *testing.T) {
	p := write(t, sample)
	dir := filepath.Dir(p)
	if err := os.WriteFile(filepath.Join(dir, "opnsense-config.xml"), []byte("<opnsense/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	infra, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	data, src, err := infra.OPNsenseConfig()
	if err != nil || string(data) != "<opnsense/>" || src != filepath.Join(dir, "opnsense-config.xml") {
		t.Fatalf("got %q from %q, err %v", data, src, err)
	}
}

func TestOPNsenseConfigFileMissing(t *testing.T) {
	infra, err := Load(write(t, sample))
	if err != nil {
		t.Fatal(err)
	}
	// Never the built-in copy for a file-based declaration.
	if _, _, err := infra.OPNsenseConfig(); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("want ErrNotExist, got %v", err)
	}
}

func TestBuiltin(t *testing.T) {
	infra, err := LoadBuiltin()
	if _, ferr := embedded.ReadFile(embeddedInfra); ferr != nil {
		if os.Getenv("PVELAB_REQUIRE_BUILTIN") != "" {
			t.Fatal("release build without built-in declaration")
		}
		if !errors.Is(err, ErrNoBuiltin) {
			t.Fatalf("want ErrNoBuiltin, got %v", err)
		}
		return
	}
	if err != nil || !infra.Builtin() || infra.Path() != BuiltinPath {
		t.Fatalf("builtin load: %+v, %v", infra, err)
	}
	changes, err := infra.SyncVMTemplate(98765)
	if err != nil || len(changes) == 0 || !infra.Builtin() {
		t.Fatalf("in-memory sync: %v %v", changes, err)
	}
	for k, vm := range infra.VirtualMachines {
		if vm.TargetTemplate != 98765 {
			t.Fatalf("in-memory sync did not set %s", k)
		}
	}
	again, _ := LoadBuiltin()
	for _, vm := range again.VirtualMachines {
		if vm.TargetTemplate == 98765 {
			t.Fatal("sync must not change the embedded copy")
		}
	}
	if _, src, err := infra.OPNsenseConfig(); err != nil || src != "built-in copy" {
		t.Fatalf("builtin OPNsense: %q %v", src, err)
	}
}

func TestWireGuardDeclaration(t *testing.T) {
	ok := WireGuard{Network: "10.10.30.0/24", Port: 51820, PeerAddress: "10.10.30.2", Routes: []string{"10.10.10.0/24"}}
	n, server, peer, routes, err := ok.Parsed()
	if err != nil || n.String() != "10.10.30.0/24" || server.String() != "10.10.30.1" || peer.String() != "10.10.30.2" || len(routes) != 1 {
		t.Fatalf("Parsed = %v %v %v %v %v", n, server, peer, routes, err)
	}
	for name, mod := range map[string]func(*WireGuard){
		"empty":                 func(w *WireGuard) { w.Network = "" },
		"host bits":             func(w *WireGuard) { w.Network = "10.10.30.1/24" },
		"peer outside":          func(w *WireGuard) { w.PeerAddress = "10.10.31.2" },
		"peer = server":         func(w *WireGuard) { w.PeerAddress = "10.10.30.1" },
		"port":                  func(w *WireGuard) { w.Port = 0 },
		"no routes":             func(w *WireGuard) { w.Routes = nil },
		"default route":         func(w *WireGuard) { w.Routes = []string{"0.0.0.0/0"} },
		"route overlaps tunnel": func(w *WireGuard) { w.Routes = []string{"10.10.0.0/16"} },
		"tunnel too big":        func(w *WireGuard) { w.Network = "10.0.0.0/8"; w.PeerAddress = "10.0.0.2" },
		"bad route":             func(w *WireGuard) { w.Routes = []string{"10.10.10.1/24"} },
		"IPv6 route":            func(w *WireGuard) { w.Routes = []string{"10.10.10.0/24", "fd00::/64"} },
	} {
		w := ok
		mod(&w)
		if _, _, _, _, err := w.Parsed(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestValidateRejectsDHCP(t *testing.T) {
	path := write(t, strings.Replace(sample, `ip_address: "10.10.10.101/24"`, `ip_address: "dhcp"`, 1))
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "no DHCP") {
		t.Fatalf("got %v", err)
	}
}

func TestValidateIPv4Only(t *testing.T) {
	path := write(t, strings.Replace(sample, `ip_address: "10.10.10.101/24"`, `ip_address: "fd00::101/64"`, 1))
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "IPv4") {
		t.Fatalf("got %v", err)
	}
}

// The VPN must not overlap LAN or DMZ and must route the peer's resolver.
func TestValidateWireGuardAgainstTopology(t *testing.T) {
	for name, mod := range map[string]func(*Infrastructure){
		"tunnel in the DMZ": func(i *Infrastructure) {
			i.OPNsense.WireGuard.Network = "10.10.20.0/26"
			i.OPNsense.WireGuard.PeerAddress = "10.10.20.2"
		},
		"resolver unrouted": func(i *Infrastructure) { i.OPNsense.WireGuard.Routes = []string{"10.10.20.0/24"} },
	} {
		infra, err := Load(filepath.Join("..", "..", "..", "config", "infrastructure.yml"))
		if err != nil {
			t.Fatal(err)
		}
		mod(infra)
		if err := infra.validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
