package cli

import (
	"bufio"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/benascode/proxmox-homelab-services/go/internal/config"
	"github.com/benascode/proxmox-homelab-services/go/internal/wg"
)

// wireguardCommand creates the VPN keys and the admin peer's configuration.
// Both run locally; the keys never leave the secrets file and the device.
func (a *app) wireguardCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "wireguard",
		Short: "WireGuard VPN on OPNsense: keys and the admin peer's configuration",
	}
	var keysFile string
	keys := &cobra.Command{
		Use:   "keys",
		Short: "Create the VPN keys (server, peer, preshared) as environment lines",
		Long: `Creates new keys and appends them as KEY=value lines to --output (created
0600), e.g. the local secrets file; refuses if the file already holds
WireGuard keys. Without --output the lines go to stdout. New keys take
effect when OPNsense is re-created ("pvelabctl pve opnsense").`,
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			k, err := wg.Generate()
			if err != nil {
				return err
			}
			lines := fmt.Sprintf("%s=%s\n%s=%s\n%s=%s\n", wg.EnvServerKey, k.Server, wg.EnvPeerKey, k.Peer, wg.EnvPresharedKey, k.Preshared)
			if keysFile == "" {
				_, err := fmt.Fprint(a.out, lines)
				return err
			}
			if err := appendSecrets(keysFile, lines, wg.EnvServerKey, wg.EnvPeerKey, wg.EnvPresharedKey); err != nil {
				return err
			}
			a.ok("WireGuard keys appended to %s", keysFile)
			return nil
		},
	}
	keys.Flags().StringVarP(&keysFile, "output", "o", "", "append to this file (0600) instead of printing")

	var out string
	client := &cobra.Command{
		Use:   "client-config",
		Short: "Write the wg-quick configuration of the admin peer",
		Long: `Renders the peer configuration from the keys (OPNSENSE_WG_*), the WAN
address (OPNSENSE_WAN_ADDRESS) and opnsense.wireguard in the declaration.
It holds the peer's private key: import it into the WireGuard app (e.g.
"qrencode -t ansiutf8 < file" for a phone) and delete the file.`,
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			infra, err := a.loadInfra()
			if err != nil {
				return err
			}
			cfg, err := peerConfig(infra, os.Getenv(config.EnvOPNsenseWANAddress))
			if err != nil {
				return err
			}
			if out == "" {
				_, err := fmt.Fprint(a.out, cfg)
				return err
			}
			if err := writePrivate(out, cfg); err != nil {
				return err
			}
			a.ok("peer configuration written to %s (0600)", out)
			return nil
		},
	}
	client.Flags().StringVarP(&out, "output", "o", "", "write to this file (0600) instead of stdout")
	cmd.AddCommand(keys, client)
	return cmd
}

// peerConfig renders the admin peer's configuration.
func peerConfig(infra *config.Infrastructure, wanAddress string) (string, error) {
	w := infra.OPNsense.WireGuard
	if w.Network == "" {
		return "", errors.New("opnsense.wireguard is not declared")
	}
	_, _, peer, routes, err := w.Parsed()
	if err != nil {
		return "", err
	}
	wan, err := netip.ParseAddr(strings.TrimSpace(wanAddress))
	if err != nil || !wan.Is4() {
		return "", fmt.Errorf("%s: %q is not an IPv4 address", config.EnvOPNsenseWANAddress, wanAddress)
	}
	dns, err := netip.ParseAddr(infra.OPNsense.LANAddress)
	if err != nil {
		return "", fmt.Errorf("opnsense.lan_address: %w", err)
	}
	k, err := wg.KeysFromEnv()
	if err != nil {
		return "", err
	}
	return wg.ClientConfig(k, wg.Peer{
		Address: netip.PrefixFrom(peer, 32), DNS: dns, Domain: infra.Network.Domain,
		Endpoint:   netip.AddrPortFrom(wan, uint16(w.Port)), //nolint:gosec // G115: Parsed checks 1-65535
		AllowedIPs: routes,
	})
}

// writePrivate writes data to path with mode 0600 (also an existing file).
func writePrivate(path, data string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.WriteString(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// appendSecrets appends lines to path (created 0600) unless one of the
// variables is already set there.
func appendSecrets(path, lines string, vars ...string) error {
	if f, err := os.Open(path); err == nil {
		// A last line without newline would merge with the first key.
		if st, err := f.Stat(); err == nil && st.Size() > 0 {
			last := make([]byte, 1)
			if _, err := f.ReadAt(last, st.Size()-1); err == nil && last[0] != '\n' {
				lines = "\n" + lines
			}
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimPrefix(strings.TrimSpace(sc.Text()), "export ")
			for _, v := range vars {
				if strings.HasPrefix(line, v+"=") {
					_ = f.Close()
					return fmt.Errorf("%s already sets %s - remove the old WireGuard keys first", path, v)
				}
			}
		}
		_ = f.Close()
		if err := sc.Err(); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.WriteString(lines); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
