package cli

import (
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/benascode/proxmox-homelab-services/go/internal/config"
	"github.com/benascode/proxmox-homelab-services/go/internal/pve"
)

func (a *app) metricsCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "metrics",
		Short: "Proxmox metric server (OpenTelemetry)",
	}
	var gateway string
	var port int
	register := &cobra.Command{
		Use:   "register",
		Short: "Register the Alloy gateway as OpenTelemetry metric server",
		Long: `Registers the Alloy gateway container as Proxmox metric server of type
opentelemetry (OTLP/HTTP, gzip). An existing entry is replaced.

Uses the API token from PM_API_URL, PM_API_TOKEN_ID and PM_API_TOKEN_SECRET
(the CI secrets), so it runs without SSH in the deploy pipeline.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			infra, err := a.loadInfra()
			if err != nil {
				return err
			}
			addr, err := gatewayAddress(infra, gateway)
			if err != nil {
				return err
			}
			ip, _, _ := strings.Cut(addr, "/")

			apiURL, id, secret := os.Getenv("PM_API_URL"), os.Getenv("PM_API_TOKEN_ID"), os.Getenv("PM_API_TOKEN_SECRET")
			if apiURL == "" || id == "" || secret == "" {
				return fmt.Errorf("PM_API_URL, PM_API_TOKEN_ID and PM_API_TOKEN_SECRET must be set")
			}
			https, err := pve.NewHTTPS(apiURL, pve.HTTPSOptions{Fingerprint: a.opts.fingerprint, VerifyChain: true})
			if err != nil {
				return err
			}
			https.UseToken(id, secret)
			client := pve.NewClient(https, nil, a.errOut)

			a.step("Registering metric server %s -> http://%s:%d/v1/metrics", metricServerID, ip, port)
			if err := client.RegisterOTelMetricServer(cmd.Context(), pve.MetricServer{
				ID: metricServerID, Server: ip, Port: port, Protocol: "http", Path: "/v1/metrics",
			}); err != nil {
				return err
			}
			a.ok("metric server %s registered", metricServerID)
			return nil
		},
	}
	register.Flags().StringVar(&gateway, "gateway", "", "key of the Alloy gateway guest (default: the guest in group alloy_gateway)")
	register.Flags().IntVar(&port, "port", 4318, "OTLP/HTTP port of the gateway")
	cmd.AddCommand(register)
	return cmd
}

// gatewayAddress returns the address of the guest (container or VM) with
// the given key, or of the only guest in the Ansible group alloy_gateway -
// the same group OpenTofu puts into the inventory.
func gatewayAddress(infra *config.Infrastructure, key string) (string, error) {
	addrs, groups := map[string]string{}, map[string][]string{}
	for k, ct := range infra.Containers {
		addrs[k], groups[k] = ct.IPAddress, ct.Groups
	}
	for k, vm := range infra.VirtualMachines {
		addrs[k], groups[k] = vm.IPAddress, vm.Groups
	}
	if key != "" {
		addr, ok := addrs[key]
		if !ok {
			return "", fmt.Errorf("guest %q not declared in %s", key, infra.Path())
		}
		return addr, nil
	}
	var found []string
	for k, g := range groups {
		if slices.Contains(g, "alloy_gateway") {
			found = append(found, k)
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("need exactly one guest in group alloy_gateway, found %d (use --gateway)", len(found))
	}
	return addrs[found[0]], nil
}
