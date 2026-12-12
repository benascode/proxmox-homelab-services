package cli

import (
	"context"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/benascode/proxmox-homelab-services/go/internal/pve"
)

// tofuReplaceCommand prints -replace arguments for the guests of a group
// (deploy option rebuild_kubernetes: new cluster on fresh VMs).
func (a *app) tofuReplaceCommand() *cobra.Command {
	var group string
	cmd := &cobra.Command{
		Use:   "tofu-replace",
		Short: "Print tofu -replace arguments for the guests of an inventory group",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			infra, err := a.loadInfra()
			if err != nil {
				return err
			}
			var args []string
			for k, v := range infra.VirtualMachines {
				if slices.Contains(v.Groups, group) {
					args = append(args, fmt.Sprintf("-replace=proxmox_virtual_environment_vm.vm[%q]", k))
				}
			}
			for k, c := range infra.Containers {
				if slices.Contains(c.Groups, group) {
					args = append(args, fmt.Sprintf("-replace=proxmox_virtual_environment_container.ct[%q]", k))
				}
			}
			if len(args) == 0 {
				return fmt.Errorf("no guest in group %s", group)
			}
			sort.Strings(args)
			_, err = fmt.Fprintln(a.out, strings.Join(args, "\n"))
			return err
		},
	}
	cmd.Flags().StringVar(&group, "group", "k8s", "inventory group")
	return cmd
}

// tofuExcludeCommand prints -exclude arguments for the protected
// containers: "destroy" removes everything else instead of failing
// halfway at the first protected guest.
func (a *app) tofuExcludeCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "tofu-exclude-protected",
		Short: "Print tofu -exclude arguments for the protected containers (destroy keeps them)",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			infra, err := a.loadInfra()
			if err != nil {
				return err
			}
			var args []string
			for k, c := range infra.Containers {
				if c.Protection {
					args = append(args, fmt.Sprintf("-exclude=proxmox_virtual_environment_container.ct[%q]", k))
				}
			}
			sort.Strings(args)
			if len(args) == 0 {
				return nil
			}
			_, err = fmt.Fprintln(a.out, strings.Join(args, "\n"))
			return err
		},
	}
}

// hostCheckCommand compares the host firewall with the hardening (read
// only, API token): differences become warnings in the workflow log.
func (a *app) hostCheckCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "host-check",
		Short: "Warn if the host firewall differs from \"pvelabctl pve harden\" (only reads)",
		Long: `Reads the Proxmox firewall with the CI token (PM_API_*) and prints a
GitHub warning for every difference to the hardening: firewall off, policy,
ipsets (VPN, runner, ADMIN_ALLOWED_SOURCES if set) and the rules. The fix is
"pvelabctl pve harden" from the admin machine. The command only reads (the
token could change cluster firewall options with Sys.Modify; it does not).`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			infra, err := a.loadInfra()
			if err != nil {
				return err
			}
			admin, haveAdmin := os.LookupEnv(EnvAdminAllowedSources)
			plan, err := newHardenPlan(infra, admin)
			if err != nil {
				return err
			}
			client, err := a.tokenClient()
			if err != nil {
				return err
			}
			node := a.opts.node
			if node == "" {
				nodes, err := client.Nodes(cmd.Context())
				if err != nil {
					return err
				}
				if len(nodes) != 1 {
					return fmt.Errorf("%d nodes: set PVE_NODE", len(nodes))
				}
				node = nodes[0]
			}
			// Without the variable the break-glass ipset is not compared;
			// set but empty means: it must be empty.
			diffs, err := hostDiffs(cmd.Context(), client, node, plan, haveAdmin)
			if err != nil {
				// Reading the firewall needs Sys.Audit: report, don't fail.
				fmt.Fprintf(a.out, "::warning::host check not possible: %v\n", err)
				return nil
			}
			for _, d := range diffs {
				fmt.Fprintf(a.out, "::warning::host hardening differs: %s - run \"pvelabctl pve harden\"\n", d)
			}
			if len(diffs) == 0 {
				a.ok("host firewall matches the hardening")
			}
			return nil
		},
	}
}

func hostDiffs(ctx context.Context, api *pve.Client, node string, plan *hardenPlan, checkAdmin bool) ([]string, error) {
	var diffs []string
	var opts map[string]any
	if err := api.Get(ctx, "/cluster/firewall/options", nil, &opts); err != nil {
		return nil, err
	}
	if fmt.Sprint(opts["enable"]) != "1" {
		diffs = append(diffs, "the firewall is off")
	}
	// Proxmox defaults: policy_in DROP, policy_out ACCEPT, nosmurfs on.
	if v, ok := opts["policy_in"]; ok && fmt.Sprint(v) != "DROP" {
		diffs = append(diffs, "the incoming policy is not DROP")
	}
	if v, ok := opts["policy_out"]; ok && fmt.Sprint(v) != "ACCEPT" {
		diffs = append(diffs, "the outgoing policy is not ACCEPT")
	}
	var nodeOpts map[string]any
	if err := api.Get(ctx, "/nodes/"+node+"/firewall/options", nil, &nodeOpts); err != nil {
		return nil, err
	}
	if fmt.Sprint(nodeOpts["enable"]) == "0" {
		diffs = append(diffs, "the node firewall is off")
	}
	if fmt.Sprint(nodeOpts["tcpflags"]) != "1" {
		diffs = append(diffs, "the node option tcpflags is off")
	}
	if v, ok := nodeOpts["nosmurfs"]; ok && fmt.Sprint(v) != "1" {
		diffs = append(diffs, "the node option nosmurfs is off")
	}
	var alias struct {
		CIDR string `json:"cidr"`
	}
	switch err := api.Get(ctx, "/cluster/firewall/aliases/"+aliasLocalNetwork, nil, &alias); {
	case pve.NotFound(err):
		diffs = append(diffs, "alias "+aliasLocalNetwork+" is missing (the management ipset includes the auto-detected network)")
	case err != nil:
		return nil, err
	case !aliasCIDREqual(alias.CIDR, plan.localNetwork()):
		diffs = append(diffs, "alias "+aliasLocalNetwork+" is "+alias.CIDR)
	}
	for name, want := range plan.ipsets() {
		if name == ipsetAdmin && !checkAdmin {
			continue
		}
		var have []ipsetEntry
		if err := api.Get(ctx, "/cluster/firewall/ipset/"+name, nil, &have); err != nil {
			if pve.NotFound(err) {
				diffs = append(diffs, "ipset "+name+" is missing")
				continue
			}
			return nil, err
		}
		var got, exp []string
		for _, e := range have {
			if e.excluded() {
				diffs = append(diffs, fmt.Sprintf("ipset %s excludes %s (nomatch)", name, e.CIDR))
			}
			got = append(got, e.CIDR)
		}
		for _, p := range want {
			exp = append(exp, cidrOf(p))
		}
		sort.Strings(got)
		sort.Strings(exp)
		if !slices.Equal(got, exp) {
			diffs = append(diffs, fmt.Sprintf("ipset %s has %d entries, the declaration %d", name, len(got), len(exp)))
		}
	}
	var rules []fwRuleState
	if err := api.Get(ctx, "/nodes/"+node+"/firewall/rules", nil, &rules); err != nil {
		return nil, err
	}
	if !pvelabRulesMatch(rules, plan.rules()) {
		diffs = append(diffs, "the [pvelab] node rules differ (missing, disabled, changed or not at the top)")
	}
	return diffs, nil
}
