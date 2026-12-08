package cli

import "testing"

func TestCtrLine(t *testing.T) {
	c := ctr{vmid: 10011, env: []string{"DEBIAN_FRONTEND=noninteractive"}}
	got := c.line([]string{"psql", "-c", "SELECT 'x'", ""})
	want := `pct exec 10011 -- env DEBIAN_FRONTEND=noninteractive psql -c 'SELECT '"'"'x'"'"'' ''`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if got := (ctr{}).line([]string{"pvesm", "path", "local:iso/a b.iso"}); got != `pvesm path 'local:iso/a b.iso'` {
		t.Fatalf("host line: %s", got)
	}
}

func TestIACKeyLines(t *testing.T) {
	in := "ssh-ed25519 AAA1 iac\r\nssh-ed25519 AAA2 other\nssh-ed25519 AAA3 iac-old\nssh-rsa AAA4 iac\n"
	if got := iacKeyLines(in); got != "ssh-ed25519 AAA1 iac\nssh-rsa AAA4 iac" {
		t.Fatalf("got %q", got)
	}
	if iacKeyLines("") != "" {
		t.Fatal("keys from empty file")
	}
}
