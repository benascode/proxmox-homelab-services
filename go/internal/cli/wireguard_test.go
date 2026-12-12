package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/benascode/proxmox-homelab-services/go/internal/config"
	"github.com/benascode/proxmox-homelab-services/go/internal/wg"
)

func TestPeerConfig(t *testing.T) {
	infra, err := config.Load(filepath.Join("..", "..", "..", "config", "infrastructure.yml"))
	if err != nil {
		t.Fatal(err)
	}
	k, _ := wg.Generate()
	t.Setenv(wg.EnvServerKey, k.Server)
	t.Setenv(wg.EnvPeerKey, k.Peer)
	t.Setenv(wg.EnvPresharedKey, k.Preshared)
	cfg, err := peerConfig(infra, "203.0.113.10")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Endpoint = 203.0.113.10:51820", "Address = 10.10.30.2/32", "DNS = 10.10.10.1, home.arpa", "AllowedIPs = 10.10.10.0/24, 10.10.20.0/24"} {
		if !strings.Contains(cfg, want) {
			t.Errorf("missing %q", want)
		}
	}
	if _, err := peerConfig(infra, ""); err == nil {
		t.Error("missing WAN address accepted")
	}
}

func TestAppendSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets")
	if err := os.WriteFile(path, []byte("OTHER=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := appendSecrets(path, "A=1\nB=2\n", "A", "B"); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(path)
	got, _ := os.ReadFile(path)
	if st.Mode().Perm() != 0o600 || string(got) != "OTHER=1\nA=1\nB=2\n" {
		t.Fatalf("mode %v content %q", st.Mode().Perm(), got)
	}
	if err := appendSecrets(path, "A=3\n", "A"); err == nil {
		t.Fatal("existing key overwritten")
	}
	// No newline at the end of the file: the new line stays separate.
	noNL := filepath.Join(t.TempDir(), "secrets")
	if err := os.WriteFile(noNL, []byte("OTHER=1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := appendSecrets(noNL, "A=1\n", "A"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(noNL); string(got) != "OTHER=1\nA=1\n" {
		t.Fatalf("content %q", got)
	}
}

func TestWritePrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "peer.conf")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writePrivate(path, "new"); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(path)
	got, _ := os.ReadFile(path)
	if st.Mode().Perm() != 0o600 || string(got) != "new" {
		t.Fatalf("mode %v content %q", st.Mode().Perm(), got)
	}
}
