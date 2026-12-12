package cli

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/benascode/proxmox-homelab-services/go/internal/guest"
	"github.com/benascode/proxmox-homelab-services/go/internal/opnsense"
)

// opnsenseAPICommand groups the API helpers for the running firewall. They
// run on the runner (LAN) from Ansible, with the API credentials in
// OPNSENSE_API_KEY and OPNSENSE_API_SECRET.
func (a *app) opnsenseAPICommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "opnsense",
		Short: "Manage the running OPNsense through its API (web GUI certificate, DNS names)",
	}
	var baseURL, caFile, enrolledFile string
	var ips []net.IP
	var names []string
	home, _ := os.UserHomeDir()
	pf := cmd.PersistentFlags()
	pf.StringVar(&baseURL, "url", "", "web GUI / API base URL (default: https://<opnsense.lan_address> of the declaration)")
	pf.StringVar(&caFile, "ca", "", "lab root CA (PEM)")
	pf.IPSliceVar(&ips, "ip", nil, "address the web GUI certificate must be valid for (repeatable; default: the URL host)")
	pf.StringSliceVar(&names, "name", nil, "DNS name the web GUI certificate must contain (repeatable; checked, not used to authenticate the connection)")
	pf.StringVar(&enrolledFile, "enrolled-file", filepath.Join(home, ".cache", "pvelab", "opnsense-enrolled"),
		"written after the lab certificate is installed; from then on the initial certificate is refused")
	_ = cmd.MarkPersistentFlagRequired("ca")

	// Only a missing marker allows the initial certificate; any other
	// error (e.g. permissions) counts as enrolled.
	enrolled := func() bool {
		_, err := os.Stat(enrolledFile)
		return !errors.Is(err, fs.ErrNotExist)
	}
	markEnrolled := func() error {
		if err := os.MkdirAll(filepath.Dir(enrolledFile), 0o700); err != nil {
			return err
		}
		return os.WriteFile(enrolledFile, []byte(baseURL+"\n"), 0o600)
	}

	client := func() (*opnsense.Client, *x509.Certificate, error) {
		if baseURL == "" {
			infra, err := a.loadInfra()
			if err != nil {
				return nil, nil, err
			}
			if infra.OPNsense.LANAddress == "" {
				return nil, nil, errors.New("opnsense.lan_address is not declared: use --url")
			}
			baseURL = "https://" + infra.OPNsense.LANAddress
		}
		roots, err := guest.ReadChain(caFile)
		if err != nil {
			return nil, nil, err
		}
		pool := x509.NewCertPool()
		for _, r := range roots {
			pool.AddCert(r)
		}
		want := make([]string, 0, len(ips))
		for _, ip := range ips {
			want = append(want, ip.String())
		}
		c, err := opnsense.NewClient(baseURL, os.Getenv(opnsense.EnvAPIKey), os.Getenv(opnsense.EnvAPISecret), pool, want)
		if err != nil {
			return nil, nil, err
		}
		c.AllowInitial = !enrolled()
		c.CertNames = names
		return c, roots[0], nil
	}

	var renew time.Duration
	check := &cobra.Command{
		Use:   "webgui-cert-check",
		Short: "Exit 0 if the web GUI serves a lab certificate that does not expire soon",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, _, err := client()
			if err != nil {
				return err
			}
			c.AllowExpired = true
			// The connection only succeeds for a lab chain (expired is
			// accepted here, to renew it) or the initial certificate (see
			// opnsense.Client).
			leaf, _, err := c.ServedLeaf(cmd.Context())
			if err != nil {
				if enrolled() {
					return fmt.Errorf("%w (a re-created firewall serves its initial certificate again: delete %s once)", err, enrolledFile)
				}
				return err
			}
			if c.ServedExpired() {
				a.warn("the web GUI certificate EXPIRED on %s - accepted only to renew it", leaf.NotAfter.Format(time.RFC3339))
			}
			if err := webGUICertCurrent(c.IsInitial(leaf), leaf, names, renew, time.Now()); err != nil {
				return fmt.Errorf("reissue: %w", err)
			}
			// A verified lab certificate is served: from now on the
			// initial one is refused (also after a lost runner cache or
			// an install that stopped before writing the marker).
			if !enrolled() {
				if err := markEnrolled(); err != nil {
					return err
				}
			}
			a.ok("web GUI certificate valid until %s", leaf.NotAfter.Format(time.RFC3339))
			return nil
		},
	}
	check.Flags().DurationVar(&renew, "renew-before", 30*24*time.Hour, "reissue when the certificate expires within this time")

	install := &cobra.Command{
		Use:   "webgui-cert-install",
		Short: "Install the certificate bundle from stdin (Vault issue response) as web GUI certificate",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, root, err := client()
			if err != nil {
				return err
			}
			// Renewal of an expired certificate (see webgui-cert-check).
			c.AllowExpired = true
			b, err := opnsense.ParseBundle(cmd.InOrStdin())
			if err != nil {
				return err
			}
			want, err := opnsense.ParseCerts(b.Certificate)
			if err != nil {
				return fmt.Errorf("certificate: %w", err)
			}
			if len(want) != 1 {
				return errors.New("certificate: want exactly one PEM certificate")
			}
			if err := c.InstallWebGUICert(cmd.Context(), b, root); err != nil {
				return err
			}
			// The GUI restarts deferred; wait until it serves the new leaf.
			deadline := time.Now().Add(2 * time.Minute)
			for {
				leaf, _, err := c.ServedLeaf(cmd.Context())
				if err == nil && leaf.Equal(want[0]) {
					if err := markEnrolled(); err != nil {
						return err
					}
					a.ok("web GUI serves the new certificate (valid until %s)", leaf.NotAfter.Format(time.RFC3339))
					return nil
				}
				if time.Now().After(deadline) {
					return errors.New("the web GUI did not switch to the new certificate within 2 minutes")
				}
				select {
				case <-cmd.Context().Done():
					return cmd.Context().Err()
				case <-time.After(3 * time.Second):
				}
			}
		},
	}
	cmd.AddCommand(check, install, a.opnsenseDNSCommand(func() (*opnsense.Client, error) {
		c, _, err := client()
		if c != nil {
			c.PendingFile = filepath.Join(filepath.Dir(enrolledFile), "unbound-pending")
		}
		return c, err
	}))
	return cmd
}

// webGUICertCurrent reports why the served certificate must be replaced.
func webGUICertCurrent(initial bool, leaf *x509.Certificate, names []string, renew time.Duration, now time.Time) error {
	if initial {
		return errors.New("initial self-signed certificate")
	}
	for _, n := range names {
		if err := leaf.VerifyHostname(n); err != nil {
			return fmt.Errorf("not valid for %s", n)
		}
	}
	if left := leaf.NotAfter.Sub(now); left <= renew {
		return fmt.Errorf("expires %s (in %s)", leaf.NotAfter.Format(time.RFC3339), left.Round(time.Hour))
	}
	return nil
}
