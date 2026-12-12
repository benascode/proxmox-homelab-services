package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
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
opentelemetry (OTLP over HTTPS with certificate check, gzip). The host must
trust the lab root CA ("pvelabctl pve harden" installs it and registers the
server itself); until then a failed certificate check is only a warning.
An existing entry is replaced.

Uses the API token from PM_API_URL, PM_API_TOKEN_ID and PM_API_TOKEN_SECRET
(the CI secrets), so it runs without SSH in the deploy pipeline.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := a.tokenClient()
			if err != nil {
				return err
			}
			err = a.registerMetricServerAt(cmd.Context(), client, gateway, port)
			if err != nil && tlsTrustError(err) {
				// First deploy: the host does not trust the lab CA yet;
				// "pve harden" installs it and registers the server.
				fmt.Fprintf(a.out, "::warning::metric server not registered: %v - run \"pvelabctl pve harden\" once after the first deploy (it installs the lab root CA on the host and registers the server)\n", err)
				return nil
			}
			return err
		},
	}
	register.Flags().StringVar(&gateway, "gateway", "", "key of the Alloy gateway guest (default: the guest in group alloy_gateway)")
	register.Flags().IntVar(&port, "port", gatewayOTLPPort, "OTLP/HTTP port of the gateway (TLS)")
	cmd.AddCommand(register, a.metricsCheckCommand())
	return cmd
}

// registerMetricServer registers the gateway of the declaration (port
// 4318) with client (CI token or root session).
func (a *app) registerMetricServer(ctx context.Context, client *pve.Client) error {
	return a.registerMetricServerAt(ctx, client, "", gatewayOTLPPort)
}

func (a *app) registerMetricServerAt(ctx context.Context, client *pve.Client, gateway string, port int) error {
	infra, err := a.loadInfra()
	if err != nil {
		return err
	}
	addr, err := gatewayAddress(infra, gateway)
	if err != nil {
		return err
	}
	ip, _, _ := strings.Cut(addr, "/")
	a.step("Registering metric server %s -> https://%s:%d/v1/metrics", metricServerID, ip, port)
	// Proxmox tests the connection (TLS included) before it saves.
	if err := client.RegisterOTelMetricServer(ctx, pve.MetricServer{
		ID: metricServerID, Server: ip, Port: port, Protocol: "https", Path: "/v1/metrics",
	}); err != nil {
		return err
	}
	a.ok("metric server %s registered", metricServerID)
	return nil
}

// gatewayOTLPPort is the OTLP/HTTP port of the Alloy gateway
// (alloy_gateway_otlp_http_port in the Ansible role; a test compares).
const gatewayOTLPPort = 4318

// tlsTrustError reports a failed certificate check of the gateway (the
// connection test of Proxmox).
func tlsTrustError(err error) bool {
	// Only an answer of the API (not a transport error to Proxmox itself)
	// that reports the failed certificate check of its connection test.
	var apiErr *pve.APIError
	if !errors.As(err, &apiErr) || apiErr.Status == http.StatusBadRequest {
		return false
	}
	m := strings.ToLower(apiErr.Message)
	return strings.Contains(m, "certificate verify failed")
}

// ciCommand holds helpers for the CI pipelines.
func (a *app) ciCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ci",
		Short: "Helpers for the CI pipelines",
	}
	cmd.AddCommand(a.tofuReplaceCommand(), a.tofuExcludeCommand(), a.hostCheckCommand())
	cmd.AddCommand(&cobra.Command{
		Use:   "mask-nodes",
		Short: "Print GitHub Actions mask commands for the Proxmox node names",
		Long: `Prints "::add-mask::<node>" for every node of the host, so public
workflow logs (OpenTofu plans show node_name) do not reveal the host name.

Uses the API token from PM_API_URL, PM_API_TOKEN_ID and PM_API_TOKEN_SECRET.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := a.tokenClient()
			if err != nil {
				return err
			}
			nodes, err := client.Nodes(cmd.Context())
			if err != nil {
				return err
			}
			if len(nodes) == 0 || slices.Contains(nodes, "") {
				return fmt.Errorf("the API returned no usable node names")
			}
			for _, n := range nodes {
				fmt.Fprintf(a.out, "::add-mask::%s\n", n)
			}
			return nil
		},
	})
	return cmd
}

// tokenClient returns an API client authenticated with the CI token from
// PM_API_URL, PM_API_TOKEN_ID and PM_API_TOKEN_SECRET.
func (a *app) tokenClient() (*pve.Client, error) {
	apiURL, id, secret := os.Getenv("PM_API_URL"), os.Getenv("PM_API_TOKEN_ID"), os.Getenv("PM_API_TOKEN_SECRET")
	if apiURL == "" || id == "" || secret == "" {
		return nil, fmt.Errorf("PM_API_URL, PM_API_TOKEN_ID and PM_API_TOKEN_SECRET must be set")
	}
	https, err := pve.NewHTTPS(apiURL, pve.HTTPSOptions{Fingerprint: a.opts.fingerprint, VerifyChain: true})
	if err != nil {
		return nil, err
	}
	https.UseToken(id, secret)
	return pve.NewClient(https, nil, a.errOut), nil
}

// gatewayAddress returns the address of the guest (container or VM) with
// the given key, or of the only guest in the Ansible group alloy_gateway -
// the same group OpenTofu puts into the inventory.
func gatewayAddress(infra *config.Infrastructure, key string) (string, error) {
	if key != "" {
		if ct, ok := infra.Containers[key]; ok {
			return ct.IPAddress, nil
		}
		if vm, ok := infra.VirtualMachines[key]; ok {
			return vm.IPAddress, nil
		}
		return "", fmt.Errorf("guest %q not declared in %s", key, infra.Path())
	}
	addr, err := guestAddressInGroup(infra, "alloy_gateway")
	if err != nil {
		return "", fmt.Errorf("%w (use --gateway)", err)
	}
	return addr, nil
}

// guestAddressInGroup returns the address (as declared, with prefix
// length) of the only guest in the Ansible group.
func guestAddressInGroup(infra *config.Infrastructure, group string) (string, error) {
	var found []string
	for _, ct := range infra.Containers {
		if slices.Contains(ct.Groups, group) {
			found = append(found, ct.IPAddress)
		}
	}
	for _, vm := range infra.VirtualMachines {
		if slices.Contains(vm.Groups, group) {
			found = append(found, vm.IPAddress)
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("need exactly one guest in group %s, found %d", group, len(found))
	}
	return found[0], nil
}
