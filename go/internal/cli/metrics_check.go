package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// proxmoxSeries are the metric families the Proxmox dashboard and alerts
// use. Their names come from the OpenTelemetry metric server of Proxmox
// and may change with a Proxmox release: the deploy checks them.
var proxmoxSeries = []string{"proxmox_node_cpustat_cpu", "proxmox_vm_uptime", "proxmox_storage_used"}

func (a *app) metricsCheckCommand() *cobra.Command {
	var mimir, caFile string
	var wait time.Duration
	var strict bool
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Wait until the Proxmox metric families arrive in Mimir",
		Long: `Queries Mimir for the series of the node, the guests and the storages
(` + fmt.Sprint(proxmoxSeries) + `) and waits up to --wait until all of them
have data from the last 10 minutes. Fails if only some arrive: a Proxmox update
may have renamed them (dashboard and alerts would be empty). If none arrive,
Proxmox sends nothing - usually because the host does not trust the gateway's
lab certificate yet ("pvelabctl pve harden" after the first deploy): only a
warning, unless --strict.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := caClient(caFile)
			if err != nil {
				return err
			}
			if mimir == "" {
				infra, err := a.loadInfra()
				if err != nil {
					return err
				}
				// The address of the Mimir guest is a SAN of its
				// certificate (DNS names are optional).
				addr, err := guestAddressInGroup(infra, "mimir")
				if err != nil {
					return err
				}
				ip, _, _ := strings.Cut(addr, "/")
				mimir = "https://" + net.JoinHostPort(ip, "9009")
			}
			a.step("Checking the Proxmox metrics in %s", mimir)
			err = waitForSeries(cmd.Context(), client, mimir, proxmoxSeries, wait, 15*time.Second, func(name string, n int) {
				a.ok("%s: %d series", name, n)
			})
			if errors.Is(err, errNoProxmoxMetrics) && !strict {
				// Expected until "pve harden" installed the lab CA on
				// the host (first deploy); Grafana alerts as well.
				fmt.Fprintf(a.out, "::warning::%v - does the host trust the lab root CA? Run \"pvelabctl pve harden\" once after the first deploy\n", err)
				return nil
			}
			return err
		},
	}
	cmd.Flags().StringVar(&mimir, "mimir", "", "Mimir base URL (default: https://<address of the mimir guest>:9009)")
	cmd.Flags().StringVar(&caFile, "ca", "", "lab root CA (PEM); default: system trust")
	cmd.Flags().DurationVar(&wait, "wait", 10*time.Minute, "how long to wait for the series")
	cmd.Flags().BoolVar(&strict, "strict", false, "fail also when no Proxmox metrics arrive at all")
	return cmd
}

func caClient(caFile string) (*http.Client, error) {
	tr := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: no certificate", caFile)
		}
		tr.RootCAs = pool
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tr}}, nil
}

// seriesCount returns the number of series of name with samples in the
// last 10 minutes.
func seriesCount(ctx context.Context, c *http.Client, base, name string) (int, error) {
	q := url.Values{"query": {"count(last_over_time(" + name + "[10m]))"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/prometheus/api/v1/query?"+q.Encode(), nil)
	if err != nil {
		return 0, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("query %s: %s", name, resp.Status)
	}
	var r struct {
		Status string `json:"status"`
		Data   struct {
			Result []struct {
				Value []any `json:"value"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &r); err != nil || r.Status != "success" {
		return 0, fmt.Errorf("query %s: unexpected answer", name)
	}
	if len(r.Data.Result) == 0 || len(r.Data.Result[0].Value) != 2 {
		return 0, nil
	}
	s, _ := r.Data.Result[0].Value[1].(string)
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, fmt.Errorf("query %s: %w", name, err)
	}
	return int(f), nil
}

// errNoProxmoxMetrics: not a single family arrived - Proxmox sends
// nothing (e.g. the host does not trust the gateway certificate yet),
// unlike a partial result, which points at renamed metrics.
var errNoProxmoxMetrics = errors.New("no Proxmox metrics at all")

// waitForSeries polls until every name has series or wait is over.
func waitForSeries(ctx context.Context, c *http.Client, base string, names []string, wait, every time.Duration, found func(string, int)) error {
	deadline := time.Now().Add(wait)
	pending := append([]string(nil), names...)
	var lastErr error
	for {
		lastErr = nil // only errors of the last round count
		var still []string
		for _, n := range pending {
			cnt, err := seriesCount(ctx, c, base, n)
			if err != nil {
				lastErr = err
			}
			if err != nil || cnt == 0 {
				still = append(still, n)
				continue
			}
			found(n, cnt)
		}
		if len(still) == 0 {
			return nil
		}
		pending = still
		if time.Now().After(deadline) {
			if lastErr != nil {
				return fmt.Errorf("no data for %v within %s (last error: %w)", pending, wait, lastErr)
			}
			if len(pending) == len(names) {
				return fmt.Errorf("%w within %s", errNoProxmoxMetrics, wait)
			}
			return fmt.Errorf("no data for %v within %s: renamed by a Proxmox update? Adjust the dashboard, the alerts and proxmoxSeries", pending, wait)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(every):
		}
	}
}
