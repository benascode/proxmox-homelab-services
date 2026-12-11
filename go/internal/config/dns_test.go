package config

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/benascode/proxmox-homelab-services/go/internal/opnsense"
)

func TestHostRecordsOfTheDeclaration(t *testing.T) {
	infra, err := Load(filepath.Join("..", "..", "..", DefaultPath))
	if err != nil {
		t.Fatal(err)
	}
	recs, err := infra.HostRecords()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]opnsense.HostRecord{}
	for _, r := range recs {
		got[r.Hostname] = r
	}
	for name, addr := range map[string]string{
		"grafana": "10.10.20.150", "grafana-lxc": "10.10.20.150", "vault": "10.10.10.160",
		"mail": "10.10.20.160", "opnsense": "10.10.10.1", "runner": "10.10.10.11",
	} {
		if got[name].Address != addr {
			t.Errorf("%s: got %q, want %s", name, got[name].Address, addr)
		}
	}
	if !got["grafana-lxc"].PTR || got["grafana"].PTR || got["opnsense"].PTR {
		t.Error("only the hostname gets the PTR record")
	}
	if infra.Domain() != "home.arpa" {
		t.Errorf("domain %q", infra.Domain())
	}
}

func TestHostRecordsRejects(t *testing.T) {
	base := func() *Infrastructure {
		return &Infrastructure{
			Runner:     Runner{Hostname: "runner-lxc", Interfaces: []Interface{{IPAddress: "10.0.0.11/24"}}},
			Containers: map[string]Container{"a": {Hostname: "a-lxc", IPAddress: "10.0.0.2/24", DNSNames: []string{"a"}}},
		}
	}
	for name, mod := range map[string]func(*Infrastructure){
		"duplicate": func(i *Infrastructure) { i.Runner.DNSNames = []string{"a"} },
		"upper":     func(i *Infrastructure) { i.Runner.DNSNames = []string{"Runner"} },
		"dot":       func(i *Infrastructure) { i.Runner.DNSNames = []string{"x.y"} },
		"address":   func(i *Infrastructure) { i.Containers["b"] = Container{Hostname: "b", IPAddress: "dhcp"} },
		"domain":    func(i *Infrastructure) { i.Network.Domain = "home..arpa" },
		"opnsense":  func(i *Infrastructure) { i.OPNsense.DNSNames = []string{"fw"} },
	} {
		i := base()
		if _, err := i.HostRecords(); err != nil {
			t.Fatalf("%s: base rejected: %v", name, err)
		}
		mod(i)
		if _, err := i.HostRecords(); err == nil || strings.TrimSpace(err.Error()) == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}
