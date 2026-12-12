// Package cli implements the pvelabctl commands.
package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/benascode/proxmox-homelab-services/go/internal/config"
)

// Version is set at build time (-ldflags "-X ...cli.Version=v1.2.3").
var Version = "dev"

type globalOptions struct {
	configPath  string
	configSet   bool // --config given explicitly (even if empty)
	host        string
	node        string
	apiUser     string
	sshUser     string
	sshKey      string
	transport   string
	fingerprint string
	yes         bool
}

type app struct {
	opts   globalOptions
	out    io.Writer
	errOut io.Writer
	in     io.Reader
	stdin  *bufio.Reader
	infra  *config.Infrastructure
	sess   *session

	opnsenseImage string
	// opnsenseManualImport skips the automatic config import.
	opnsenseManualImport bool
	ansibleKeyFile       string
	rotateToken          bool
}

// Execute runs the CLI and returns the process exit code.
func Execute(ctx context.Context) int {
	a := &app{out: os.Stdout, errOut: os.Stderr, in: os.Stdin}
	root := a.rootCommand()
	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(a.errOut, "Error:", err)
		return 1
	}
	return 0
}

func (a *app) rootCommand() *cobra.Command {
	home, _ := os.UserHomeDir()
	root := &cobra.Command{
		Use:   "pvelabctl",
		Short: "Prepare and operate the Proxmox VE homelab",
		Long: `pvelabctl prepares a Proxmox VE host for the homelab (IaC user,
bridges, templates, OPNsense, CI runner), keeps config/infrastructure.yml in
sync with the host, registers the OpenTelemetry metric server and installs the
pinned toolchain for CI.

Host commands use the Proxmox API (root@pam login) and fall back to pvesh over
SSH when the API is not reachable. Steps that have no API (image
customisation, OPNsense image, commands inside the runner container) use SSH.

"pvelabctl guest" holds the helpers Ansible installs on the lab guests
(Vault unseal/snapshot/issue, certificate checks and metrics, keystore).`,
		Version:       Version,
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRun: func(cmd *cobra.Command, _ []string) {
			a.opts.configSet = cmd.Flags().Changed("config")
		},
	}
	f := root.PersistentFlags()
	f.StringVarP(&a.opts.configPath, "config", "c", "", "infrastructure declaration (default: config/infrastructure.yml in the repository)")
	f.StringVar(&a.opts.host, "host", os.Getenv("PVE_HOST"), "Proxmox host ($PVE_HOST; default: proxmox.host from the config)")
	f.StringVar(&a.opts.node, "node", os.Getenv("PVE_NODE"), "Proxmox node ($PVE_NODE; default: the only node of the host)")
	f.StringVar(&a.opts.apiUser, "api-user", envOr("PVE_API_USER", "root@pam"), "API login user (password from $PVE_PASSWORD or prompt)")
	f.StringVar(&a.opts.sshUser, "ssh-user", "root", "SSH user on the Proxmox host")
	f.StringVar(&a.opts.sshKey, "ssh-key", filepath.Join(home, ".ssh", "iac"), "SSH private key for the Proxmox host")
	f.StringVar(&a.opts.transport, "transport", "auto", "host access: auto (API, SSH fallback), api or ssh")
	f.StringVar(&a.opts.fingerprint, "fingerprint", os.Getenv("PVE_FINGERPRINT"), "pin the API certificate (SHA-256); default: not verified (self-signed)")
	f.BoolVarP(&a.opts.yes, "yes", "y", false, "do not ask for confirmation")
	_ = root.RegisterFlagCompletionFunc("transport", cobra.FixedCompletions([]string{"auto", "api", "ssh"}, cobra.ShellCompDirectiveNoFileComp))
	_ = root.MarkPersistentFlagFilename("config", "yml", "yaml")
	_ = root.MarkPersistentFlagFilename("ssh-key")

	root.AddCommand(a.pveCommand(), a.infraCommand(), a.metricsCommand(), a.ciCommand(), a.toolsCommand(), a.guestCommand(), a.opnsenseAPICommand(), a.wireguardCommand())
	return root
}

// loadInfra loads the declaration once (searching upwards for the repo).
func (a *app) loadInfra() (*config.Infrastructure, error) {
	if a.infra != nil {
		return a.infra, nil
	}
	path := a.opts.configPath
	if a.opts.configSet && path == "" {
		return nil, errors.New("--config is empty")
	}
	if path == "" {
		found, err := findUp(config.DefaultPath)
		if err != nil {
			if !errors.Is(err, errNotFound) {
				return nil, err
			}
			// Outside the repository: use the copy of the release tag.
			infra, berr := config.LoadBuiltin()
			if errors.Is(berr, config.ErrNoBuiltin) {
				return nil, err
			} else if berr != nil {
				return nil, berr
			}
			a.warn("%s not found - using the copy built into pvelabctl %s", config.DefaultPath, Version)
			a.infra = infra
			return infra, nil
		}
		path = found
	}
	infra, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	a.infra = infra
	return infra, nil
}

var errNotFound = errors.New("not found")

// findUp looks for rel in the working directory and its parents.
func findUp(rel string) (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		candidate := filepath.Join(dir, rel)
		if _, err := os.Stat(candidate); err == nil {
			return candidate, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return "", err // e.g. no permission: never fall back silently
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("%s %w (run inside the proxmox-homelab-services checkout or pass --config)", rel, errNotFound)
		}
		dir = parent
	}
}

// repoRoot is the directory that contains config/.
func (a *app) repoRoot() (string, error) {
	infra, err := a.loadInfra()
	if err != nil {
		return "", err
	}
	if infra.Builtin() {
		return "", fmt.Errorf("needs the repository checkout (%s not found)", config.DefaultPath)
	}
	root := filepath.Dir(filepath.Dir(infra.Path()))
	if _, err := os.Stat(filepath.Join(root, "ansible", "requirements.txt")); err != nil {
		return "", fmt.Errorf("%s is not the repository root: %w", root, err)
	}
	return root, nil
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

var errAborted = errors.New("aborted")
