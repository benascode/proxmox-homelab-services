package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"
)

// The OPNsense Nano image asks on its serial console (primary console of
// the image) whether to import a configuration - only on the first boot
// and only for a few seconds. pvelabctl answers it: any key, then the
// config ISO's device. The boot banner afterwards shows the interface
// addresses of the imported configuration.
var (
	importerPromptRE = regexp.MustCompile(`Press any key to start the configuration importer`)
	importerDeviceRE = regexp.MustCompile(`Select device to import from[^\n]*:`)
)

// Timeouts of the import (variables for the tests).
var (
	importerPromptTimeout = 5 * time.Minute
	importerDeviceTimeout = time.Minute
	importerBannerTimeout = 10 * time.Minute
)

// serialConsole collects console output and waits for patterns in it.
type serialConsole struct {
	mu      sync.Mutex
	buf     []byte
	changed chan struct{}
	in      io.Writer
}

func newSerialConsole(in io.Writer) *serialConsole {
	return &serialConsole{changed: make(chan struct{}, 1), in: in}
}

// Write receives console output.
func (c *serialConsole) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.buf = append(c.buf, p...)
	// Bounded: only the recent output matters for the patterns.
	if len(c.buf) > 64<<10 {
		c.buf = c.buf[len(c.buf)-32<<10:]
	}
	c.mu.Unlock()
	select {
	case c.changed <- struct{}{}:
	default:
	}
	return len(p), nil
}

// expect waits until re matches the output since the last match.
func (c *serialConsole) expect(ctx context.Context, re *regexp.Regexp, timeout time.Duration) error {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		c.mu.Lock()
		if loc := re.FindIndex(c.buf); loc != nil {
			c.buf = c.buf[loc[1]:]
			c.mu.Unlock()
			return nil
		}
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return fmt.Errorf("no %q on the serial console within %s", re.String(), timeout)
		case <-c.changed:
		}
	}
}

func (c *serialConsole) send(s string) error {
	_, err := io.WriteString(c.in, s)
	return err
}

// consoleSession attaches to the serial console, boots the VM and runs
// the steps: wait for re, then send answer (if any). connect attaches
// (stdin, output) until its context ends; start boots the VM. The console
// is attached first, so a short prompt is not missed.
type consoleStep struct {
	re      *regexp.Regexp
	timeout time.Duration
	answer  string
}

func consoleSession(ctx context.Context, connect func(context.Context, io.Reader, io.Writer) error,
	start func(context.Context) error, steps []consoleStep) error {
	pr, pw := io.Pipe()
	defer pw.Close()
	con := newSerialConsole(pw)
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	attached := make(chan error, 1)
	go func() {
		err := connect(cctx, pr, con)
		// A send after the console went away fails instead of blocking.
		_ = pr.CloseWithError(errors.New("serial console closed"))
		attached <- err
	}()

	// The prompts are answered while the start task is still polled: the
	// importer waits only a few seconds for a key.
	started := make(chan error, 1)
	go func() { started <- start(cctx) }()
	for _, st := range steps {
		errc := make(chan error, 1)
		go func() { errc <- con.expect(cctx, st.re, st.timeout) }()
	wait:
		for {
			select {
			case err := <-errc:
				if err != nil {
					return err
				}
				break wait
			case err := <-started:
				if err != nil {
					return fmt.Errorf("start: %w", err)
				}
				started = nil // receive from nil blocks: done
			case err := <-attached:
				if err == nil {
					err = errors.New("closed")
				}
				return fmt.Errorf("serial console: %w", err)
			}
		}
		if st.answer != "" {
			if err := con.send(st.answer); err != nil {
				return err
			}
		}
	}
	if started != nil {
		if err := <-started; err != nil {
			return fmt.Errorf("start: %w", err)
		}
	}
	return nil
}

// bannerRE matches the boot banner line of the LAN interface.
func bannerRE(lanAddress string) *regexp.Regexp {
	return regexp.MustCompile(`LAN \([a-z0-9]+\)\s+-> v4: ` + regexp.QuoteMeta(lanAddress) + `/`)
}

// importOPNsenseConfig answers the configuration importer on the first
// boot and waits for the boot banner with lanAddress on the LAN interface.
func importOPNsenseConfig(ctx context.Context, connect func(context.Context, io.Reader, io.Writer) error,
	start func(context.Context) error, lanAddress string) error {
	err := consoleSession(ctx, connect, start, []consoleStep{
		{importerPromptRE, importerPromptTimeout, " "},
		{importerDeviceRE, importerDeviceTimeout, "cd0\r"},
		{bannerRE(lanAddress), importerBannerTimeout, ""},
	})
	if err != nil && strings.Contains(err.Error(), "LAN") {
		return fmt.Errorf("imported configuration not active: %w", err)
	}
	return err
}

// waitOPNsenseBanner boots the VM and waits for the banner with
// lanAddress: the imported configuration survived a restart.
func waitOPNsenseBanner(ctx context.Context, connect func(context.Context, io.Reader, io.Writer) error,
	start func(context.Context) error, lanAddress string) error {
	return consoleSession(ctx, connect, start, []consoleStep{{bannerRE(lanAddress), importerBannerTimeout, ""}})
}
