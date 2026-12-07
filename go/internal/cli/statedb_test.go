package cli

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

func TestStateDBScript(t *testing.T) {
	s := renderStateDBScript()
	if left := regexp.MustCompile(`@[A-Z]+@`).FindAllString(s, -1); len(left) > 0 {
		t.Fatalf("placeholders left: %v", left)
	}
	for _, want := range []string{"postgresql-19", "createdb -O tofu tofu_state", "set listen_addresses ''", "PGCLUSTER=19/main", pgdgFingerprint} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	cmd := exec.Command(bash, "-n")
	cmd.Stdin = strings.NewReader(s)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("bash -n: %v\n%s", err, out)
	}
}

func TestPGDGKeyEmbedded(t *testing.T) {
	if !strings.Contains(string(pgdgKey), "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Fatal("PGDG key not embedded")
	}
}
