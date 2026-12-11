package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/benascode/proxmox-homelab-services/go/internal/opnsense"
)

// opnsenseDNSCommand syncs the internal DNS names of the declaration
// (hostname and dns_names of every guest) into Unbound on OPNsense.
func (a *app) opnsenseDNSCommand(client func() (*opnsense.Client, error)) *cobra.Command {
	var check bool
	cmd := &cobra.Command{
		Use:   "dns-sync",
		Short: "Make the Unbound host overrides match config/infrastructure.yml",
		Long: `Creates one host override per name (<name>.<network.domain>) for the
hostname and dns_names of every guest, the runner and the firewall, updates
changed ones and deletes managed ones that are no longer declared. Overrides
created by hand (other description) are left alone. Exits 0 without a
change when everything matches; --check only reports.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			infra, err := a.loadInfra()
			if err != nil {
				return err
			}
			recs, err := infra.HostRecords()
			if err != nil {
				return err
			}
			c, err := client()
			if err != nil {
				return err
			}
			if check {
				res, err := c.DiffHostOverrides(cmd.Context(), recs)
				if err != nil {
					return err
				}
				a.reportDNS(res)
				return nil
			}
			res, err := c.SyncHostOverrides(cmd.Context(), recs)
			a.reportDNS(res)
			if err != nil {
				return err
			}
			if res.Changed() {
				// Parsed by Ansible (changed_when).
				fmt.Fprintln(cmd.OutOrStdout(), "dns-sync: changed")
			} else {
				a.ok("%d DNS names up to date", len(recs))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&check, "check", false, "only show the differences")
	return cmd
}

func (a *app) reportDNS(res opnsense.SyncResult) {
	for _, l := range []struct {
		what  string
		names []string
	}{{"added", res.Added}, {"updated", res.Updated}, {"deleted", res.Deleted}} {
		if len(l.names) > 0 {
			a.ok("%s: %s", l.what, strings.Join(l.names, ", "))
		}
	}
	if res.Stale {
		a.warn("Unbound did not serve the saved names - reconfigured")
	}
	if len(res.Unverified) > 0 {
		a.warn("could not check the answers of Unbound for: %s", strings.Join(res.Unverified, ", "))
	}
	if len(res.Skipped) > 0 {
		a.warn("left alone (defined by hand in OPNsense, or with aliases): %s", strings.Join(res.Skipped, ", "))
	}
}
