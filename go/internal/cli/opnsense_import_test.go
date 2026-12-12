package cli

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

// fakeFirewall plays the Nano image's first boot on a serial console.
func fakeFirewall(lan string, answerDevice bool) func(context.Context, io.Reader, io.Writer) error {
	return func(ctx context.Context, in io.Reader, out io.Writer) error {
		r := bufio.NewReader(in)
		_, _ = io.WriteString(out, "boot...\n>>> Invoking import script 'importer'\nPress any key to start the configuration importer: .")
		if _, err := r.ReadByte(); err != nil {
			return err
		}
		_, _ = io.WriteString(out, "\n<QEMU DVD-ROM> (cd0)\nSelect device to import from (e.g. ada0) or leave blank to exit: ")
		dev, err := r.ReadString('\r')
		if err != nil {
			return err
		}
		if !answerDevice || dev != "cd0\r" {
			return errors.New("unexpected device " + dev)
		}
		_, _ = io.WriteString(out, "\n*** opnsense.home.arpa ***\n LAN (vtnet1)    -> v4: "+lan+"/24\n")
		<-ctx.Done()
		return nil
	}
}

func TestImportOPNsenseConfig(t *testing.T) {
	started := false
	start := func(context.Context) error { started = true; return nil }
	if err := importOPNsenseConfig(t.Context(), fakeFirewall("10.10.10.1", true), start, "10.10.10.1"); err != nil || !started {
		t.Fatalf("import: %v (started %v)", err, started)
	}
}

func TestImportOPNsenseConfigWrongAddress(t *testing.T) {
	old := importerBannerTimeout
	importerBannerTimeout = 200 * time.Millisecond
	t.Cleanup(func() { importerBannerTimeout = old })
	err := importOPNsenseConfig(t.Context(), fakeFirewall("192.168.1.1", true), func(context.Context) error { return nil }, "10.10.10.1")
	if err == nil || !strings.Contains(err.Error(), "not active") {
		t.Fatalf("got %v", err)
	}
}

func TestImportOPNsenseConfigNoPrompt(t *testing.T) {
	old := importerPromptTimeout
	importerPromptTimeout = 200 * time.Millisecond
	t.Cleanup(func() { importerPromptTimeout = old })
	silent := func(ctx context.Context, _ io.Reader, _ io.Writer) error { <-ctx.Done(); return nil }
	err := importOPNsenseConfig(t.Context(), silent, func(context.Context) error { return nil }, "10.10.10.1")
	if err == nil || !strings.Contains(err.Error(), "configuration importer") {
		t.Fatalf("got %v", err)
	}
}

func TestImportOPNsenseConfigConsoleFails(t *testing.T) {
	broken := func(context.Context, io.Reader, io.Writer) error { return errors.New("no socket") }
	err := importOPNsenseConfig(t.Context(), broken, func(context.Context) error { return nil }, "10.10.10.1")
	if err == nil || !strings.Contains(err.Error(), "no socket") {
		t.Fatalf("got %v", err)
	}
}

func TestWaitOPNsenseBanner(t *testing.T) {
	boot := func(ctx context.Context, _ io.Reader, out io.Writer) error {
		_, _ = io.WriteString(out, "*** opnsense ***\n LAN (vtnet1)    -> v4: 10.10.10.1/24\n")
		<-ctx.Done()
		return nil
	}
	if err := waitOPNsenseBanner(t.Context(), boot, func(context.Context) error { return nil }, "10.10.10.1"); err != nil {
		t.Fatal(err)
	}
}
