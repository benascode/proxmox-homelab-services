package cli

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// testIfaces are the interfaces the banner must show.
var testIfaces = []bannerIface{
	{"WAN", netip.MustParsePrefix("203.0.113.10/26")},
	{"LAN", netip.MustParsePrefix("10.10.10.1/24")},
	{"DMZ", netip.MustParsePrefix("10.10.20.1/24")},
}

// banner is the boot banner of OPNsense (LAN first, as OPNsense prints it).
func banner(lan, wan, dmz string) string {
	return "\n*** opnsense.home.arpa ***\n LAN (vtnet1)    -> v4: " + lan + "\n WAN (vtnet0)    -> v4: " + wan +
		"\n DMZ (vtnet2)    -> v4: " + dmz + "\n"
}

// fakeFirewall plays the Nano image's first boot on a serial console.
func fakeFirewall(bannerText string, answerDevice bool) func(context.Context, io.Reader, io.Writer) error {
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
		_, _ = io.WriteString(out, bannerText)
		<-ctx.Done()
		return nil
	}
}

func TestImportOPNsenseConfig(t *testing.T) {
	started := false
	start := func(context.Context) error { started = true; return nil }
	if err := importOPNsenseConfig(t.Context(), fakeFirewall(banner("10.10.10.1/24", "203.0.113.10/26", "10.10.20.1/24"), true), start, testIfaces); err != nil || !started {
		t.Fatalf("import: %v (started %v)", err, started)
	}
}

func TestImportOPNsenseConfigWrongAddress(t *testing.T) {
	old := importerBannerTimeout
	importerBannerTimeout = 200 * time.Millisecond
	t.Cleanup(func() { importerBannerTimeout = old })
	// Default LAN address (import failed) and an interface without
	// address (partial import) are both detected.
	for name, text := range map[string]string{
		"default LAN": banner("192.168.1.1/24", "203.0.113.10/26", "10.10.20.1/24"),
		"WAN missing": "\n LAN (vtnet1)    -> v4: 10.10.10.1/24\n WAN (vtnet0)    -> \n DMZ (vtnet2)    -> v4: 10.10.20.1/24\n",
		"DMZ wrong":   banner("10.10.10.1/24", "203.0.113.10/26", "10.10.20.1/25"),
	} {
		err := importOPNsenseConfig(t.Context(), fakeFirewall(text, true), func(context.Context) error { return nil }, testIfaces)
		if !errors.Is(err, errBanner) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestImportOPNsenseConfigNoPrompt(t *testing.T) {
	old := importerPromptTimeout
	importerPromptTimeout = 200 * time.Millisecond
	t.Cleanup(func() { importerPromptTimeout = old })
	silent := func(ctx context.Context, _ io.Reader, _ io.Writer) error { <-ctx.Done(); return nil }
	err := importOPNsenseConfig(t.Context(), silent, func(context.Context) error { return nil }, testIfaces)
	if err == nil || !strings.Contains(err.Error(), "configuration importer") {
		t.Fatalf("got %v", err)
	}
}

func TestImportOPNsenseConfigConsoleFails(t *testing.T) {
	broken := func(context.Context, io.Reader, io.Writer) error { return errors.New("no socket") }
	err := importOPNsenseConfig(t.Context(), broken, func(context.Context) error { return nil }, testIfaces)
	if err == nil || !strings.Contains(err.Error(), "no socket") {
		t.Fatalf("got %v", err)
	}
}

func TestWaitOPNsenseBanner(t *testing.T) {
	boot := func(ctx context.Context, _ io.Reader, out io.Writer) error {
		_, _ = io.WriteString(out, banner("10.10.10.1/24", "203.0.113.10/26", "10.10.20.1/24"))
		<-ctx.Done()
		return nil
	}
	if err := waitOPNsenseBanner(t.Context(), boot, func(context.Context) error { return nil }, testIfaces); err != nil {
		t.Fatal(err)
	}
}

// One banner must show every interface: two incomplete banners together
// do not count, and errors name the interface, not the WAN address.
func TestBannerNeedsOneCompleteBanner(t *testing.T) {
	old := importerBannerTimeout
	importerBannerTimeout = 200 * time.Millisecond
	t.Cleanup(func() { importerBannerTimeout = old })
	first := "\n*** opnsense.home.arpa ***\n LAN (vtnet1)    -> v4: 10.10.10.1/24\n DMZ (vtnet2)    -> v4: 10.10.20.1/24\n"
	second := "\n*** opnsense.home.arpa ***\n LAN (vtnet1)    -> v4: 10.10.10.1/24\n WAN (vtnet0)    -> v4: 203.0.113.10/26\n"
	boot := func(ctx context.Context, _ io.Reader, out io.Writer) error {
		_, _ = io.WriteString(out, first+second)
		<-ctx.Done()
		return nil
	}
	err := waitOPNsenseBanner(t.Context(), boot, func(context.Context) error { return nil }, testIfaces)
	if err == nil || !strings.Contains(err.Error(), "banner line of DMZ") {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(err.Error(), "203.0.113") || strings.Contains(err.Error(), `203\.0`) {
		t.Fatalf("error shows the WAN address: %v", err)
	}
}

// A prefix length cut by a write does not match a shorter declared one.
func TestBannerLineMustBeComplete(t *testing.T) {
	old := importerBannerTimeout
	importerBannerTimeout = 200 * time.Millisecond
	t.Cleanup(func() { importerBannerTimeout = old })
	ifaces := []bannerIface{{"DMZ", netip.MustParsePrefix("10.10.20.1/2")}}
	boot := func(ctx context.Context, _ io.Reader, out io.Writer) error {
		_, _ = io.WriteString(out, "\n*** opnsense ***\n DMZ (vtnet2)    -> v4: 10.10.20.1/2")
		time.Sleep(50 * time.Millisecond)
		_, _ = io.WriteString(out, "4\n")
		<-ctx.Done()
		return nil
	}
	if err := waitOPNsenseBanner(t.Context(), boot, func(context.Context) error { return nil }, ifaces); err == nil {
		t.Fatal("/24 accepted for a declared /2")
	}
}
