package cli

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/spf13/cobra"

	"github.com/benascode/proxmox-homelab-services/go/internal/guest"
)

// guestCommand groups the helpers that run on the lab guests. Ansible
// copies pvelabctl to /usr/local/bin there; systemd units and roles call
// these commands (no shell scripts on the guests).
func (a *app) guestCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "guest",
		Short: "Helpers run on the lab guests (installed there by Ansible)",
	}
	var timeout time.Duration
	wait := &cobra.Command{
		Use:   "wait-path PATH",
		Short: "Wait until PATH exists (e.g. a network namespace created by Docker)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return guest.WaitPath(cmd.Context(), args[0], timeout)
		},
	}
	wait.Flags().DurationVar(&timeout, "timeout", 2*time.Minute, "give up after this time")
	var rd guest.Redirect
	var tlsMin string
	redirect := &cobra.Command{
		Use:   "redirect",
		Short: "Redirect plain HTTP to the HTTPS port of the web UI (systemd service)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			switch tlsMin {
			case "1.2":
				rd.TLSMin = tls.VersionTLS12
			case "1.3":
				rd.TLSMin = tls.VersionTLS13
			default:
				return fmt.Errorf("--tls-min %q: want 1.2 or 1.3", tlsMin)
			}
			return rd.Serve(cmd.Context())
		},
	}
	redirect.Flags().StringVar(&tlsMin, "tls-min", "1.2", "minimum TLS version of --tls-listen (1.2 or 1.3)")
	redirect.Flags().StringVar(&rd.Listen, "listen", ":80", "address to listen on")
	redirect.Flags().StringVar(&rd.TLSListen, "tls-listen", "", "also redirect HTTPS on this address (e.g. :443), with --cert and --key")
	redirect.Flags().StringVar(&rd.CertFile, "cert", "", "certificate chain (PEM) for --tls-listen")
	redirect.Flags().StringVar(&rd.KeyFile, "key", "", "private key (PEM) for --tls-listen")
	redirect.MarkFlagsRequiredTogether("tls-listen", "cert", "key")
	redirect.Flags().IntVar(&rd.Port, "port", 443, "HTTPS port of the web UI")
	redirect.Flags().StringVar(&rd.RootPath, "root-path", "", "redirect a request for / to this path (for a service without a start page)")
	redirect.Flags().StringSliceVar(&rd.Names, "name", nil, "host name or address of the UI (repeatable; the first is used for unknown hosts)")
	_ = redirect.MarkFlagRequired("name")
	cmd.AddCommand(a.guestVaultCommand(), a.guestCertCommand(), a.guestKeystoreCommand(), wait, redirect)
	return cmd
}

const defaultVaultInit = "/root/vault-init.json"

func (a *app) guestVaultCommand() *cobra.Command {
	var addr, initFile string
	cmd := &cobra.Command{
		Use:   "vault",
		Short: "Unseal, snapshot and issue certificates through the local Vault listener",
	}
	pf := cmd.PersistentFlags()
	pf.StringVar(&addr, "addr", "http://127.0.0.1:8210", "local (loopback) Vault listener")
	pf.StringVar(&initFile, "init-file", defaultVaultInit, "init output with unseal key and root token")

	vault := func(needInit bool) (*guest.Vault, guest.VaultInit, bool, error) {
		v, ok, err := guest.ReadVaultInit(initFile)
		if err == nil && !ok && needInit {
			err = fmt.Errorf("%s missing or empty - Vault not initialised", initFile)
		}
		return &guest.Vault{Addr: addr, Token: v.RootToken}, v, ok, err
	}

	var wait time.Duration
	unseal := &cobra.Command{
		Use:   "unseal",
		Short: "Unseal Vault with the key from the init file (no-op before init or when unsealed)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, init, ok, err := vault(false)
			if err != nil || !ok {
				return err
			}
			// Probing and unsealing need no token.
			return (&guest.Vault{Addr: addr}).Unseal(cmd.Context(), init.UnsealKeysB64[0], wait)
		},
	}
	unseal.Flags().DurationVar(&wait, "wait", time.Minute, "how long to wait for Vault to answer")

	var dir string
	var keepDays int
	snapshot := &cobra.Command{
		Use:   "snapshot",
		Short: "Save a Raft snapshot (vault-<date>.snap) and delete old ones",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if keepDays < 1 {
				return fmt.Errorf("--keep-days %d: at least 1", keepDays)
			}
			v, _, _, err := vault(true)
			if err != nil {
				return err
			}
			name, err := v.Snapshot(cmd.Context(), dir, time.Duration(keepDays)*24*time.Hour, time.Now())
			if err == nil {
				fmt.Fprintln(a.out, name)
			}
			return err
		},
	}
	snapshot.Flags().StringVar(&dir, "dir", "/var/backups/vault", "snapshot directory (0700)")
	snapshot.Flags().IntVar(&keepDays, "keep-days", 14, "delete snapshots older than this")

	issue := &cobra.Command{
		Use:   "issue",
		Short: "Issue a server certificate (role \"server\" of pki_int): JSON request on stdin, response on stdout",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			v, _, _, err := vault(true)
			if err != nil {
				return err
			}
			// The token stays on this container: callers send only the
			// request.
			return v.Issue(cmd.Context(), a.in, a.out)
		},
	}
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Initialise Vault (one key share) and write unseal key and root token to the init file (0600)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return (&guest.Vault{Addr: addr}).Init(cmd.Context(), initFile)
		},
	}
	token := &cobra.Command{
		Use:   "token",
		Short: "Print the root token (for the PKI setup by Ansible; not the unseal key)",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			_, init, _, err := vault(true)
			if err == nil {
				fmt.Fprintln(a.out, init.RootToken)
			}
			return err
		},
	}
	cmd.AddCommand(initCmd, unseal, snapshot, issue, token)
	return cmd
}

func (a *app) guestCertCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cert",
		Short: "Check lab certificates and export their expiry",
	}
	var c guest.CertCheck
	var ips []net.IP
	var renew time.Duration
	check := &cobra.Command{
		Use:   "check",
		Short: "Exit 0 if the certificate is valid for name and addresses, chains to the root CA, matches the key and does not expire soon",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			c.RenewBefore, c.Now = renew, time.Now()
			c.IPs = c.IPs[:0]
			for _, ip := range ips {
				c.IPs = append(c.IPs, ip.String())
			}
			if err := c.Check(); err != nil {
				return fmt.Errorf("reissue: %w", err)
			}
			return nil
		},
	}
	f := check.Flags()
	f.StringVar(&c.Cert, "cert", "", "certificate chain, leaf first (PEM)")
	f.StringVar(&c.Key, "key", "", "private key (PEM)")
	f.StringVar(&c.CA, "ca", "", "root CA (PEM)")
	f.StringVar(&c.Name, "name", "", "DNS name the certificate must be valid for")
	f.StringSliceVar(&c.AltNames, "alt-name", nil, "further DNS name the certificate must be valid for (repeatable)")
	f.IPSliceVar(&ips, "ip", nil, "address the certificate must be valid for (repeatable)")
	f.DurationVar(&renew, "renew-before", 30*24*time.Hour, "reissue when the certificate expires within this time")
	for _, n := range []string{"cert", "key", "ca", "name"} {
		_ = check.MarkFlagRequired(n)
	}

	var addr, servedCert string
	served := &cobra.Command{
		Use:   "served",
		Short: "Exit 0 if the TLS server at --addr presents the leaf of --cert (restart the service otherwise)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ok, err := guest.ServedMatches(cmd.Context(), addr, servedCert)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%s serves another certificate than %s", addr, servedCert)
			}
			return nil
		},
	}
	served.Flags().StringVar(&addr, "addr", "", "host:port of the TLS server")
	served.Flags().StringVar(&servedCert, "cert", "", "certificate chain, leaf first (PEM)")
	_ = served.MarkFlagRequired("addr")
	_ = served.MarkFlagRequired("cert")

	var list, dir string
	metrics := &cobra.Command{
		Use:   "metrics",
		Short: "Write homelab_cert_not_after_seconds for the listed certificates (textfile collector)",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			warnings, err := guest.WriteCertMetrics(list, dir)
			for _, w := range warnings {
				a.warn("skipped: %v", w)
			}
			return err
		},
	}
	metrics.Flags().StringVar(&list, "list", "/etc/ssl/homelab-certs.list", "file with one certificate path per line")
	metrics.Flags().StringVar(&dir, "dir", "/var/lib/node-textfile", "textfile collector directory")
	cmd.AddCommand(check, served, metrics)
	return cmd
}

func (a *app) guestKeystoreCommand() *cobra.Command {
	var keystore, password, alias, cert string
	cmd := &cobra.Command{
		Use:   "keystore",
		Short: "PKCS#12 keystore of the UniFi Network Application (built with openssl, alias unifi)",
	}
	pf := cmd.PersistentFlags()
	pf.StringVar(&keystore, "keystore", "", "keystore file")
	pf.StringVar(&password, "password", "aircontrolenterprise", "keystore password (fixed by UniFi)")
	pf.StringVar(&alias, "alias", "unifi", "alias (friendly name) of the key entry")
	pf.StringVar(&cert, "cert", "", "certificate chain, leaf first (PEM)")
	check := &cobra.Command{
		Use:   "check",
		Short: "Exit 0 if the keystore holds key (with the alias), certificate and chain",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			ok, err := guest.KeystoreMatches(keystore, password, alias, cert)
			if err != nil {
				return err
			}
			if !ok {
				return errors.New("keystore does not hold the certificate")
			}
			return nil
		},
	}
	cmd.AddCommand(check)
	return cmd
}
