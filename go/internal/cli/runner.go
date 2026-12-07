package cli

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/benascode/proxmox-homelab-services/go/internal/sshx"
)

// Pinned runner and toolchain releases (checksums from the release pages).
const (
	ghRunnerVersion = "2.338.2"
	ghRunnerSHA256  = "baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40"
	goVersion       = "1.27.4"
	goSHA256        = "7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840"
	defaultRepoURL  = "https://github.com/benascode/proxmox-homelab-services"
)

func addRunnerFlags(cmd *cobra.Command, ciSystem, ciURL *string) {
	cmd.Flags().StringVar(ciSystem, "ci", "", "CI system: github or gitlab (default: ask, github)")
	cmd.Flags().StringVar(ciURL, "url", "", "repository URL (github) or GitLab URL (gitlab)")
	_ = cmd.RegisterFlagCompletionFunc("ci", cobra.FixedCompletions([]string{"github", "gitlab"}, cobra.ShellCompDirectiveNoFileComp))
}

func (a *app) runnerCommand() *cobra.Command {
	var ciSystem, ciURL string
	cmd := &cobra.Command{
		Use:   "runner",
		Short: "Deploy the self-hosted CI runner container (token from $RUNNER_TOKEN or prompt)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			defer a.closeSession()
			return a.runRunner(cmd.Context(), ciSystem, ciURL)
		},
	}
	addRunnerFlags(cmd, &ciSystem, &ciURL)
	return cmd
}

func (a *app) runRunner(ctx context.Context, ciSystem, ciURL string) error {
	if ciSystem == "" {
		ciSystem = a.prompt("CI system (github/gitlab)", "github")
	}
	var hint string
	switch ciSystem {
	case "github":
		if ciURL == "" {
			ciURL = a.prompt("GitHub repository URL", defaultRepoURL)
		}
		hint = "Settings > Actions > Runners > New self-hosted runner (valid for 1 hour)"
	case "gitlab":
		if ciURL == "" {
			ciURL = a.prompt("GitLab URL", "https://gitlab.com")
		}
		hint = "Settings > CI/CD > Runners > Create project runner (tag: proxmox-runner)"
	default:
		return fmt.Errorf("unknown CI system %q (github, gitlab)", ciSystem)
	}

	s, err := a.session(ctx)
	if err != nil {
		return err
	}
	infra := a.infra
	r := infra.Runner
	if g, err := s.api.FindGuest(ctx, r.VMID); err != nil {
		return err
	} else if g != nil {
		return fmt.Errorf("VMID %d already exists (%s) - run teardown or remove it first", r.VMID, g.Name)
	}
	fmt.Fprintln(a.errOut, "Token:", hint)
	token, err := a.secret("RUNNER_TOKEN", "Runner registration token")
	if err != nil {
		return err
	}

	tmpl, err := s.latestLocalTemplate(ctx, infra.Proxmox.FileStorage, infra.Templates.LXCPrefix)
	if err != nil {
		return err
	}
	keys, err := s.output(ctx, `grep ' iac$' ~/.ssh/authorized_keys || true`)
	if err != nil {
		return err
	}

	params := url.Values{
		"vmid":         {itoa(r.VMID)},
		"ostemplate":   {tmpl},
		"hostname":     {r.Hostname},
		"memory":       {itoa(r.Memory)},
		"cores":        {itoa(r.Cores)},
		"nameserver":   {strings.Join(r.DNS, " ")},
		"rootfs":       {fmt.Sprintf("%s:%d", infra.Proxmox.LXCStorage, r.DiskSize)},
		"unprivileged": {"1"},
		"features":     {"nesting=1"},
		"start":        {"1"},
		"onboot":       {"1"},
		"startup":      {"order=2"}, // after OPNsense (its gateway)
	}
	for i, nic := range r.Interfaces {
		v := fmt.Sprintf("name=eth%d,bridge=%s,ip=%s", i, nic.Bridge, nic.IPAddress)
		if nic.Gateway != "" {
			v += ",gw=" + nic.Gateway
		}
		params.Set(fmt.Sprintf("net%d", i), v)
	}
	if keys != "" {
		params.Set("ssh-public-keys", keys+"\n")
	}
	a.step("Creating runner container %d (%s)", r.VMID, r.Hostname)
	if err := s.api.Task(ctx, "POST", s.node, "/nodes/"+s.node+"/lxc", params); err != nil {
		return err
	}
	a.ok("container created and started")

	// Everything inside the container needs pct exec (no API): SSH.
	pct := func(script string) error {
		return s.run(ctx, "pct exec "+itoa(r.VMID)+" -- bash -c "+sshx.Quote("set -e\n"+script))
	}
	a.step("Waiting for the network in the container")
	for i := 0; ; i++ {
		if err := pct("getent hosts deb.debian.org >/dev/null"); err == nil {
			break
		} else if i == 30 {
			return fmt.Errorf("container has no network: %w", err)
		}
		time.Sleep(2 * time.Second)
	}

	a.step("Installing base packages and Go %s", goVersion)
	if err := pct(`export DEBIAN_FRONTEND=noninteractive
apt-get update -q && apt-get upgrade -y -q
apt-get install -y -q --no-install-recommends ca-certificates curl git python3 python3-venv openssh-client sudo locales
echo 'en_US.UTF-8 UTF-8' > /etc/locale.gen && locale-gen en_US.UTF-8 && update-locale LANG=en_US.UTF-8
TGZ=go` + goVersion + `.linux-amd64.tar.gz
curl -fsSL --retry 3 -o /tmp/$TGZ https://go.dev/dl/$TGZ
echo '` + goSHA256 + `  /tmp/'$TGZ | sha256sum -c --quiet -
rm -rf /usr/local/go && tar -xzf /tmp/$TGZ -C /usr/local && rm -f /tmp/$TGZ
ln -sf /usr/local/go/bin/go /usr/local/bin/go && ln -sf /usr/local/go/bin/gofmt /usr/local/bin/gofmt`); err != nil {
		return err
	}

	c, err := s.SSH(ctx)
	if err != nil {
		return err
	}
	var user string
	if ciSystem == "github" {
		user = "runner"
		a.step("Installing GitHub Actions runner %s", ghRunnerVersion)
		if err := pct(`id runner >/dev/null 2>&1 || useradd -m -s /bin/bash runner
cd /home/runner
TGZ=actions-runner-linux-x64-` + ghRunnerVersion + `.tar.gz
curl -fsSL --retry 3 -o $TGZ https://github.com/actions/runner/releases/download/v` + ghRunnerVersion + `/$TGZ
echo '` + ghRunnerSHA256 + `  '$TGZ | sha256sum -c --quiet -
mkdir -p actions-runner && tar -xzf $TGZ -C actions-runner && rm -f $TGZ
chown -R runner:runner actions-runner
./actions-runner/bin/installdependencies.sh >/dev/null`); err != nil {
			return err
		}
		// The token goes through stdin, never onto a command line.
		cfg := "pct exec " + itoa(r.VMID) + " -- su - runner -c " + sshx.Quote(
			`cd actions-runner && ACTIONS_RUNNER_INPUT_TOKEN="$(cat)" ./config.sh --unattended --replace --url `+sshx.Quote(ciURL)+
				` --name `+sshx.Quote(r.Hostname)+" --labels proxmox-runner --work _work")
		if _, err := c.Run(ctx, cfg, strings.NewReader(token), &prefixWriter{w: a.out}); err != nil {
			return err
		}
		if err := pct(ghRunnerUnitScript); err != nil {
			return err
		}
	} else {
		user = "gitlab-runner"
		a.step("Installing GitLab Runner from the official repository")
		if err := pct(`mkdir -p /etc/apt/keyrings
curl -fsSL -o /etc/apt/keyrings/gitlab-runner.asc https://packages.gitlab.com/runner/gitlab-runner/gpgkey
printf '%s\n' 'Types: deb' 'URIs: https://packages.gitlab.com/runner/gitlab-runner/debian/' 'Suites: trixie' 'Components: main' 'Signed-By: /etc/apt/keyrings/gitlab-runner.asc' > /etc/apt/sources.list.d/gitlab-runner.sources
apt-get update -q && apt-get install -y -q gitlab-runner`); err != nil {
			return err
		}
		reg := "pct exec " + itoa(r.VMID) + " -- bash -c " + sshx.Quote(
			`CI_SERVER_TOKEN="$(cat)" gitlab-runner register --non-interactive --url `+sshx.Quote(ciURL)+
				` --executor shell && gitlab-runner restart`)
		if _, err := c.Run(ctx, reg, strings.NewReader(token), &prefixWriter{w: a.out}); err != nil {
			return err
		}
	}

	a.step("Generating the Ansible SSH key for %s", user)
	if err := s.run(ctx, "pct exec "+itoa(r.VMID)+" -- su - "+user+" -c "+sshx.Quote(
		"mkdir -p ~/.ssh && chmod 700 ~/.ssh && "+
			"{ [ -f ~/.ssh/ansible_id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -C ansible -f ~/.ssh/ansible_id_ed25519; }")); err != nil {
		return err
	}
	if err := a.ensureRunnerCA(ctx, s, r.VMID); err != nil {
		return err
	}
	if err := a.ensureStateDB(ctx, s, r.VMID); err != nil {
		return err
	}
	a.ok("%s runner deployed in container %d (%s)", ciSystem, r.VMID, r.Hostname)
	a.ok("SSH key: /home/%s/.ssh/ansible_id_ed25519", user)
	return nil
}

// latestLocalTemplate returns the newest downloaded LXC template with the
// prefix on the storage.
func (s *session) latestLocalTemplate(ctx context.Context, storage, prefix string) (string, error) {
	items, err := s.api.ListContent(ctx, s.node, storage, "vztmpl")
	if err != nil {
		return "", err
	}
	best := ""
	for _, it := range items {
		if strings.Contains(it.VolID, ":vztmpl/"+prefix+"_") && strings.Contains(it.VolID, "_amd64.") &&
			(best == "" || versionLess(best, it.VolID)) {
			best = it.VolID
		}
	}
	if best == "" {
		return "", fmt.Errorf("no %s template on storage %s - run \"pvelabctl pve lxc-template\" first", prefix, storage)
	}
	return best, nil
}

// runnerRegisterCommand moves the GitHub runner of an existing runner
// container to another repository (e.g. after copying the lab into a new
// repository). The container, its Ansible key and the state database stay.
func (a *app) runnerRegisterCommand() *cobra.Command {
	var repoURL string
	cmd := &cobra.Command{
		Use:   "runner-register",
		Short: "Register the existing GitHub runner container for another repository (token from $RUNNER_TOKEN or prompt)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			defer a.closeSession()
			return a.runRunnerRegister(cmd.Context(), repoURL)
		},
	}
	cmd.Flags().StringVar(&repoURL, "url", "", "repository URL (default: ask, "+defaultRepoURL+")")
	return cmd
}

func (a *app) runRunnerRegister(ctx context.Context, repoURL string) error {
	if repoURL == "" {
		repoURL = a.prompt("GitHub repository URL", defaultRepoURL)
	}
	s, err := a.session(ctx)
	if err != nil {
		return err
	}
	r := a.infra.Runner
	if g, err := s.api.FindGuest(ctx, r.VMID); err != nil {
		return err
	} else if g == nil {
		return fmt.Errorf("runner container %d does not exist - run \"pvelabctl pve runner\"", r.VMID)
	}
	fmt.Fprintln(a.errOut, "Token: Settings > Actions > Runners > New self-hosted runner (valid for 1 hour)")
	token, err := a.secret("RUNNER_TOKEN", "Runner registration token")
	if err != nil {
		return err
	}
	pct := func(script string) error {
		return s.run(ctx, "pct exec "+itoa(r.VMID)+" -- bash -c "+sshx.Quote("set -e\n"+script))
	}
	a.step("Removing the current registration in container %d", r.VMID)
	// The old repository keeps an offline entry; remove it there in
	// Settings > Actions > Runners.
	if err := pct(`cd /home/runner/actions-runner
test -x ./config.sh || { echo "no GitHub runner in this container" >&2; exit 1; }
# Only root-owned units are touched: nothing in the runner-writable
# directory runs as root.
# A listener that does not stop must not keep running next to the new one.
if [ -e /etc/systemd/system/github-runner.service ]; then systemctl disable --now github-runner.service; fi
for u in /etc/systemd/system/actions.runner.*.service; do
  [ -e "$u" ] || continue
  systemctl disable --now "$(basename "$u")"
  rm -f "$u"
done
rm -f .service .runner .credentials .credentials_rsaparams .runner_migrated .credentials_migrated`); err != nil {
		return err
	}
	a.step("Registering for %s", repoURL)
	c, err := s.SSH(ctx)
	if err != nil {
		return err
	}
	cfg := "pct exec " + itoa(r.VMID) + " -- su - runner -c " + sshx.Quote(
		`cd actions-runner && ACTIONS_RUNNER_INPUT_TOKEN="$(cat)" ./config.sh --unattended --replace --url `+sshx.Quote(repoURL)+
			` --name `+sshx.Quote(r.Hostname)+" --labels proxmox-runner --work _work")
	if _, err := c.Run(ctx, cfg, strings.NewReader(token), &prefixWriter{w: a.out}); err != nil {
		return err
	}
	if err := a.ensureRunnerCA(ctx, s, r.VMID); err != nil {
		return err
	}
	if err := pct(ghRunnerUnitScript); err != nil {
		return err
	}
	a.ok("runner %s registered for %s; remove the offline entry in the old repository", r.Hostname, repoURL)
	return nil
}

// ghRunnerUnitScript installs the runner service as a root-owned unit
// instead of svc.sh, which lives in the runner-writable directory and
// would run as root.
const ghRunnerUnitScript = `cd /home/runner/actions-runner
# Same launcher copy svc.sh would make; done as runner, so root never
# reads files from the runner-writable tree.
[ -f runsvc.sh ] || runuser -u runner -- cp bin/runsvc.sh runsvc.sh
cat > /etc/systemd/system/github-runner.service <<'UNIT'
[Unit]
Description=GitHub Actions runner
After=network-online.target
Wants=network-online.target

[Service]
User=runner
WorkingDirectory=/home/runner/actions-runner
ExecStart=/home/runner/actions-runner/runsvc.sh
KillMode=process
KillSignal=SIGTERM
TimeoutStopSec=5min
Restart=always

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now github-runner.service`

// pveRootCA is the CA that signs the API certificate of every Proxmox VE
// node of the cluster.
const pveRootCA = "/etc/pve/pve-root-ca.pem"

func (a *app) runRunnerCA(ctx context.Context) error {
	s, err := a.session(ctx)
	if err != nil {
		return err
	}
	r := a.infra.Runner
	if g, err := s.api.FindGuest(ctx, r.VMID); err != nil {
		return err
	} else if g == nil {
		return fmt.Errorf("runner container %d does not exist - run \"pvelabctl pve runner\"", r.VMID)
	}
	return a.ensureRunnerCA(ctx, s, r.VMID)
}

// ensureRunnerCA adds the Proxmox root CA to the trust store of the runner
// container, so OpenTofu verifies the API certificate.
func (a *app) ensureRunnerCA(ctx context.Context, s *session, vmid int) error {
	a.step("Trusting the Proxmox root CA in container %d", vmid)
	ca, err := s.output(ctx, "cat "+pveRootCA)
	if err != nil {
		return err
	}
	if !strings.Contains(ca, "BEGIN CERTIFICATE") {
		return fmt.Errorf("%s is not a PEM certificate", pveRootCA)
	}
	c, err := s.SSH(ctx)
	if err != nil {
		return err
	}
	cmd := "pct exec " + itoa(vmid) + " -- bash -c " + sshx.Quote(
		"set -e; cat > /usr/local/share/ca-certificates/pve-root-ca.crt; update-ca-certificates >/dev/null")
	if _, err := c.Run(ctx, cmd, strings.NewReader(strings.TrimSpace(ca)+"\n"), nil); err != nil {
		return fmt.Errorf("install the Proxmox root CA: %w", err)
	}
	a.ok("Proxmox root CA trusted; the API URL must use a name or address of the node certificate")
	return nil
}
