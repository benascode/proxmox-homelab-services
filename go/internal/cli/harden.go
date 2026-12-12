package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/benascode/proxmox-homelab-services/go/internal/config"
	"github.com/benascode/proxmox-homelab-services/go/internal/pve"
)

// EnvAdminAllowedSources lists the networks (comma-separated CIDRs or
// addresses) that may reach SSH and the web UI of the Proxmox host from
// the WAN: the break-glass access next to the VPN. Empty closes the WAN.
const EnvAdminAllowedSources = "ADMIN_ALLOWED_SOURCES"

const (
	// Proxmox firewall objects owned by pvelabctl.
	ipsetAdmin        = "pvelab-admin"
	ipsetRunner       = "pvelab-runner"
	ipsetManagement   = "management"    // SSH, web UI and consoles
	aliasLocalNetwork = "local_network" // always added to management by Proxmox
	ruleMarker        = "[pvelab]"
	// Rollback of the firewall if the host is unreachable afterwards.
	fwRollbackUnit  = "pvelab-fw-rollback"
	fwRollbackDelay = 180 * time.Second
	// Rollback and success both remove this file; only the one that
	// removes it acts (rm is atomic), so they cannot both win.
	// It is created exclusively: a second harden run refuses while one
	// is active or its rollback is pending.
	fwRollbackClaim = "/run/pvelab-fw-rollback.armed"
	// Serializes the rollback with the final enable of the firewall.
	fwLock = "/run/pvelab-fw.lock"
	// How long pve-firewall may take to apply changed rules.
	fwApplyTimeout = 90 * time.Second
)

// parseSources parses ADMIN_ALLOWED_SOURCES (addresses become /32).
func parseSources(v string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		p, err := netip.ParsePrefix(f)
		if err != nil {
			a, aerr := netip.ParseAddr(f)
			if aerr != nil {
				return nil, fmt.Errorf("%s: %q is neither a network nor an address", EnvAdminAllowedSources, f)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if !p.Addr().Is4() || p != p.Masked() {
			return nil, fmt.Errorf("%s: %q is not an IPv4 network without host bits", EnvAdminAllowedSources, f)
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("%s: %q would allow every address", EnvAdminAllowedSources, f)
		}
		out = append(out, p)
	}
	return out, nil
}

// hostLANAddress is the host's address on the bridge of the OPNsense LAN.
func hostLANAddress(infra *config.Infrastructure) (netip.Addr, error) {
	gw, err := netip.ParseAddr(infra.OPNsense.LANAddress)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("opnsense.lan_address: %w", err)
	}
	for _, b := range infra.Network.Bridges {
		if pr, err := netip.ParsePrefix(b.Address); err == nil && pr.Masked().Contains(gw) {
			return pr.Addr(), nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no bridge in network.bridges has an address in the network of %s", gw)
}

// hardenPlan holds everything harden sets on the host.
type hardenPlan struct {
	vpn      netip.Prefix   // WireGuard network: management (SSH, web UI)
	gateway  netip.Addr     // OPNsense LAN address (route to the VPN)
	bridge   string         // LAN bridge of the host
	hostLAN  string         // its address (CIDR)
	runner   netip.Addr     // runner: web UI/API only
	admin    []netip.Prefix // break-glass from the WAN
	files    []hostFile
	packages []string
}

type hostFile struct {
	path, content string
	mode          os.FileMode
	// apply activates the file; it runs on every harden run (cheap and
	// idempotent), so a failed activation is repeated next time.
	apply []string
}

// Files with special handling in runHarden.
const (
	sshdHardeningFile = "/etc/ssh/sshd_config.d/01-pvelab-hardening.conf"
	vpnRouteFile      = "/etc/systemd/system/pvelab-vpn-route.service"
)

func (p *hardenPlan) file(path string) hostFile {
	for _, f := range p.files {
		if f.path == path {
			return f
		}
	}
	panic("harden: no file " + path)
}

func newHardenPlan(infra *config.Infrastructure, adminSources string) (*hardenPlan, error) {
	w := infra.OPNsense.WireGuard
	if w.Network == "" {
		return nil, errors.New("opnsense.wireguard is not declared (the VPN is the admin access of the host)")
	}
	vpn, _, _, _, err := w.Parsed()
	if err != nil {
		return nil, err
	}
	gw, err := netip.ParseAddr(infra.OPNsense.LANAddress)
	if err != nil {
		return nil, fmt.Errorf("opnsense.lan_address: %w", err)
	}
	p := &hardenPlan{vpn: vpn, gateway: gw}
	for _, b := range infra.Network.Bridges {
		if pr, err := netip.ParsePrefix(b.Address); err == nil && pr.Masked().Contains(gw) {
			p.bridge, p.hostLAN = b.Name, b.Address
		}
	}
	if p.bridge == "" {
		return nil, fmt.Errorf("no bridge in network.bridges has an address in the network of %s", gw)
	}
	for _, b := range infra.Network.Bridges {
		if pr, err := netip.ParsePrefix(b.Address); err == nil && pr.Masked().Overlaps(vpn) {
			return nil, fmt.Errorf("opnsense.wireguard.network %s overlaps bridge %s (%s)", vpn, b.Name, pr.Masked())
		}
	}
	for _, nic := range infra.Runner.Interfaces {
		if pr, err := netip.ParsePrefix(nic.IPAddress); err == nil && nic.Bridge == p.bridge {
			p.runner = pr.Addr()
		}
	}
	if !p.runner.IsValid() {
		return nil, fmt.Errorf("the runner has no address on %s", p.bridge)
	}
	if p.admin, err = parseSources(adminSources); err != nil {
		return nil, err
	}
	p.packages = []string{"fail2ban", "unattended-upgrades"}
	p.files = hardenFiles(p)
	return p, nil
}

// hardenFiles are the configuration files harden writes on the host.
func hardenFiles(p *hardenPlan) []hostFile {
	route := fmt.Sprintf("%s via %s dev %s", p.vpn, p.gateway, p.bridge)
	return []hostFile{
		{
			// First match wins in sshd: 01- comes before the defaults.
			path: "/etc/ssh/sshd_config.d/01-pvelab-hardening.conf", mode: 0o644,
			content: `# Managed by pvelabctl pve harden
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
`,
			apply: []string{"sh", "-c", "sshd -t && systemctl reload ssh"},
		},
		{
			path: "/etc/sysctl.d/90-pvelab-hardening.conf", mode: 0o644,
			content: `# Managed by pvelabctl pve harden
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.log_martians = 1
kernel.kptr_restrict = 1
vm.swappiness = 10
`,
			apply: []string{"sysctl", "-q", "-p", "/etc/sysctl.d/90-pvelab-hardening.conf"},
		},
		{
			path: "/etc/fail2ban/filter.d/proxmox.conf", mode: 0o644,
			content: `# Managed by pvelabctl pve harden: failed web UI / API logins
[Definition]
failregex = pvedaemon\[.*authentication (verification )?failure; rhost=<HOST> user=.* msg=.*
ignoreregex =
journalmatch = _SYSTEMD_UNIT=pvedaemon.service
`,
			apply: []string{"systemctl", "restart", "fail2ban"},
		},
		{
			path: "/etc/fail2ban/jail.d/pvelab.conf", mode: 0o644,
			content: fmt.Sprintf(`# Managed by pvelabctl pve harden
[DEFAULT]
backend = systemd
bantime = 1h
findtime = 10m
maxretry = 5
ignoreip = 127.0.0.1/8 ::1 %s

[sshd]
enabled = true

[proxmox]
enabled = true
port = 8006
filter = proxmox
maxretry = 3
`, p.runner),
			apply: []string{"systemctl", "restart", "fail2ban"},
		},
		{
			path: "/etc/apt/apt.conf.d/20auto-upgrades", mode: 0o644,
			content: `// Managed by pvelabctl pve harden
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
`,
		},
		{
			// Debian security updates only; Proxmox packages and kernels
			// stay manual (apt full-upgrade, reboot in a maintenance window).
			path: "/etc/apt/apt.conf.d/52pvelab-unattended-upgrades", mode: 0o644,
			content: `// Managed by pvelabctl pve harden
#clear Unattended-Upgrade::Origins-Pattern;
Unattended-Upgrade::Origins-Pattern {
        "origin=Debian,codename=${distro_codename}-security,label=Debian-Security";
};
Unattended-Upgrade::Automatic-Reboot "false";
`,
		},
		{
			// VPN clients reach the host through OPNsense; the answers must
			// go back the same way, not out of the WAN gateway.
			path: "/etc/systemd/system/pvelab-vpn-route.service", mode: 0o644,
			content: fmt.Sprintf(`# Managed by pvelabctl pve harden
[Unit]
Description=Route the WireGuard network via OPNsense (pvelab)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/ip route replace %s
ExecStop=-/usr/sbin/ip route del %s

[Install]
WantedBy=multi-user.target
`, route, route),
			apply: []string{"sh", "-c", "systemctl daemon-reload && systemctl enable pvelab-vpn-route.service && systemctl restart pvelab-vpn-route.service"},
		},
	}
}

// firewallRule is one IN rule of the host (Proxmox firewall).
type firewallRule struct {
	action, source, proto, dport, comment string
}

// rules are the managed host rules, evaluated before any other node or
// cluster rule and before the built-in management rules: the closing DROP
// keeps SSH and the web UI closed even if another rule would accept them.
func (p *hardenPlan) rules() []firewallRule {
	return []firewallRule{
		{"ACCEPT", "+" + ipsetAdmin, "tcp", "22,8006", ruleMarker + " break-glass: SSH and web UI from " + EnvAdminAllowedSources},
		{"ACCEPT", "+" + ipsetRunner, "tcp", "8006", ruleMarker + " runner: API"},
		{"ACCEPT", "+" + ipsetManagement, "tcp", "22,8006", ruleMarker + " VPN and the host itself: SSH and web UI"},
		{"DROP", "", "tcp", "22,8006", ruleMarker + " SSH and web UI from anywhere else"},
	}
}

func (p *hardenPlan) ipsets() map[string][]netip.Prefix {
	return map[string][]netip.Prefix{
		// Proxmox adds the alias local_network (the host itself, see
		// applyFirewall) to the management ipset.
		ipsetManagement: {p.vpn},
		ipsetAdmin:      p.admin,
		ipsetRunner:     {netip.PrefixFrom(p.runner, 32)},
	}
}

// localNetwork is the value of the alias local_network: the host itself
// on its LAN bridge (nothing else gets management access through it).
func (p *hardenPlan) localNetwork() netip.Prefix {
	pr, _ := netip.ParsePrefix(p.hostLAN)
	return netip.PrefixFrom(pr.Addr(), 32)
}

func (a *app) hardenCommand() *cobra.Command {
	var force bool
	cmd := a.simple("harden", "Harden the Proxmox host: firewall, SSH, fail2ban, sysctl, security updates, VPN route", func(ctx context.Context) error {
		return a.runHarden(ctx, force)
	})
	cmd.Long = `Applies the host hardening (idempotent; run again after changes):

  - Proxmox firewall: incoming DROP; SSH and web UI only from the VPN
    (opnsense.wireguard.network), the API from the runner and, as
    break-glass from the WAN, from ADMIN_ALLOWED_SOURCES (empty: WAN closed).
    If the host is not reachable with a new connection afterwards, the
    firewall switches itself off again after 3 minutes.
  - SSH: keys only, no forwarding, MaxAuthTries 3.
  - fail2ban for SSH and the web UI; Debian security updates automatically.
  - sysctl: no ICMP redirects, kptr_restrict, swappiness 10.
  - Route of the VPN network via OPNsense; protection flag on the runner;
    expiry (1 year) on the IaC API token.
  - Trust of the lab root CA (copied from the runner after the first
    deploy): the OpenTelemetry metric server checks the gateway's
    certificate.
  - API certificate also valid for the host's LAN address, which the runner
    uses (PM_API_URL https://<LAN address>:8006/api2/json).

Run it from the VPN or from an address in ADMIN_ALLOWED_SOURCES: it refuses
otherwise (--force skips the check).`
	cmd.Flags().BoolVar(&force, "force", false, "do not check that this connection stays allowed")
	return cmd
}

func (a *app) runHarden(ctx context.Context, force bool) error {
	infra, err := a.loadInfra()
	if err != nil {
		return err
	}
	plan, err := newHardenPlan(infra, os.Getenv(EnvAdminAllowedSources))
	if err != nil {
		return err
	}
	s, err := a.session(ctx)
	if err != nil {
		return err
	}
	if _, err := s.SSH(ctx); err != nil {
		return fmt.Errorf("harden needs SSH to the host: %w", err)
	}
	h := s.onHost()
	// The firewall settings are cluster-wide, the plan covers one host.
	nodes, err := s.api.Nodes(ctx)
	if err != nil {
		return err
	}
	if len(nodes) != 1 {
		return fmt.Errorf("the cluster has %d nodes: harden sets the cluster-wide firewall for a single host only", len(nodes))
	}

	// This connection must stay allowed, or the firewall locks us out.
	client, err := h.output(ctx, "sh", "-c", `echo "${SSH_CLIENT%% *}"`)
	if err != nil {
		return err
	}
	if ip, perr := netip.ParseAddr(strings.TrimSpace(client)); perr != nil {
		if !force {
			return fmt.Errorf("cannot determine the source address of this connection (%q); use --force", client)
		}
	} else if !plan.allowed(ip) {
		if !force {
			// The VPN only works once the host routes its replies via
			// OPNsense: offer that first, it changes nothing else.
			if a.confirm(fmt.Sprintf("This connection (%s) is neither from the VPN nor from %s. Install only the return route of the VPN (%s via %s) now, so you can connect through the VPN?", ip, EnvAdminAllowedSources, plan.vpn, plan.gateway)) {
				if err := a.hardenFile(ctx, h, plan.file(vpnRouteFile)); err != nil {
					return err
				}
			}
			return fmt.Errorf("this connection comes from %s, which is neither in the VPN (%s) nor in %s: the firewall would lock it out - connect through the VPN (host %s) or add your network to %s, then run harden again (--force continues anyway)",
				ip, plan.vpn, EnvAdminAllowedSources, plan.hostLAN, EnvAdminAllowedSources)
		}
		a.warn("this connection (%s) will not be allowed by the firewall", ip)
	}
	if len(plan.admin) == 0 {
		a.warn("%s is empty: SSH and the web UI will be reachable from the VPN only", EnvAdminAllowedSources)
	}
	a.step("Hardening host %s (node %s)", s.host, s.node)
	if !a.confirm("Apply firewall, SSH, fail2ban, sysctl and update settings now?") {
		return errors.New("cancelled")
	}

	// Packages (Debian).
	a.step("Packages: %s", strings.Join(plan.packages, ", "))
	if err := h.quiet(ctx, append([]string{"env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "-q", "--no-install-recommends"}, plan.packages...)...); err != nil {
		return err
	}
	// The SSH drop-in can lock out key logins of a misconfigured host:
	// keep the old content to put it back if a new login fails.
	oldSSHD, hadSSHD, err := readHostFile(ctx, h, sshdHardeningFile)
	if err != nil {
		return err
	}
	for _, f := range plan.files {
		if err := a.hardenFile(ctx, h, f); err != nil {
			return err
		}
	}
	if err := h.quiet(ctx, "systemctl", "enable", "--now", "fail2ban.service"); err != nil {
		return err
	}
	// SSH still accepts a new connection (keys only now).
	if err := a.probeHost(ctx, s.host, false); err != nil {
		restore := []string{"rm", "-f", sshdHardeningFile}
		if hadSSHD {
			if werr := h.writeFile(ctx, sshdHardeningFile, oldSSHD, 0o644); werr != nil {
				return fmt.Errorf("SSH after the hardening: %w; restoring %s failed too: %w", err, sshdHardeningFile, werr)
			}
			restore = []string{"true"}
		}
		if rerr := h.quiet(ctx, restore...); rerr == nil {
			_ = h.quiet(ctx, "systemctl", "reload", "ssh")
		}
		return fmt.Errorf("SSH after the hardening: %w - the previous %s is back in place", err, sshdHardeningFile)
	}

	lan, err := netip.ParsePrefix(plan.hostLAN)
	if err != nil {
		return fmt.Errorf("address of %s: %w", plan.bridge, err)
	}
	// Before the firewall: with VPN-only access a later failure must not
	// leave the token or the certificate half done.
	if err := a.ensureAPICert(ctx, s, lan.Addr()); err != nil {
		return err
	}
	vaultAddr, _ := guestAddressInGroup(infra, "vault")
	vaultAddr, _, _ = strings.Cut(vaultAddr, "/")
	caOK, err := a.trustLabCA(ctx, h, infra.Runner.VMID, vaultAddr)
	if err != nil {
		return err
	}
	// With the CA in place a registration failure is a real error; the
	// remaining steps still run, the error is returned at the end.
	var metricErr error
	if caOK {
		if err := a.registerMetricServer(ctx, s.api); err != nil {
			metricErr = fmt.Errorf("metric server: %w", err)
			a.warn("%v", metricErr)
		}
	}
	if err := a.protectRunner(ctx, s, infra.Runner.VMID); err != nil {
		return errors.Join(err, metricErr)
	}
	if err := a.expireToken(ctx, s); err != nil {
		return errors.Join(err, metricErr)
	}
	return errors.Join(a.applyFirewall(ctx, s, plan), metricErr)
}

// hardenFile writes f if it differs and runs its activation command.
func (a *app) hardenFile(ctx context.Context, h ctr, f hostFile) error {
	changed, err := ensureHostFile(ctx, h, f)
	if err != nil {
		return err
	}
	if len(f.apply) > 0 {
		if err := h.quiet(ctx, f.apply...); err != nil {
			return fmt.Errorf("%s: %w", f.path, err)
		}
	}
	if changed {
		a.ok("%s written", f.path)
	} else {
		a.info("%s unchanged", f.path)
	}
	return nil
}

// readHostFile returns the content of path and whether it exists.
func readHostFile(ctx context.Context, h ctr, path string) ([]byte, bool, error) {
	ok, err := h.test(ctx, "test", "-f", path)
	if err != nil || !ok {
		return nil, false, err
	}
	b, err := h.exec(ctx, nil, nil, []string{"cat", path})
	return b, err == nil, err
}

func (p *hardenPlan) allowed(ip netip.Addr) bool {
	return p.vpn.Contains(ip) || slices.ContainsFunc(p.admin, func(n netip.Prefix) bool { return n.Contains(ip) })
}

// ensureHostFile writes f if its content differs; reports a change.
func ensureHostFile(ctx context.Context, h ctr, f hostFile) (bool, error) {
	cur, ok, err := readHostFile(ctx, h, f.path)
	if err != nil {
		return false, err
	}
	if ok && string(cur) == f.content {
		return false, nil
	}
	if err := h.writeFile(ctx, f.path, []byte(f.content), f.mode); err != nil {
		return false, err
	}
	return true, nil
}

// probeHost opens new connections (SSH, optionally the web UI port):
// existing ones survive firewall changes through connection tracking.
func (a *app) probeHost(ctx context.Context, host string, webUI bool) error {
	c, err := a.dialSSH(ctx, host, false)
	if err != nil {
		return err
	}
	_ = c.Close()
	if webUI {
		d := net.Dialer{Timeout: 10 * time.Second}
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, "8006"))
		if err != nil {
			return fmt.Errorf("web UI: %w", err)
		}
		_ = conn.Close()
	}
	return nil
}

func (a *app) protectRunner(ctx context.Context, s *session, vmid int) error {
	g, err := s.api.FindGuest(ctx, vmid)
	if err != nil || g == nil {
		return err
	}
	path := fmt.Sprintf("/nodes/%s/lxc/%d/config", g.Node, vmid)
	var cfg map[string]any
	if err := s.api.Get(ctx, path, nil, &cfg); err != nil {
		return err
	}
	if fmt.Sprint(cfg["protection"]) == "1" {
		a.info("runner %d already protected", vmid)
		return nil
	}
	if err := s.api.Put(ctx, path, url.Values{"protection": {"1"}}); err != nil {
		return err
	}
	a.ok("runner %d protected against deletion", vmid)
	return nil
}

// expireToken gives the IaC token an expiry (renew it with
// "pvelabctl pve user --rotate" and update the deploy secrets).
func (a *app) expireToken(ctx context.Context, s *session) error {
	path := "/access/users/" + iacUser + "/token/" + iacToken
	var tok struct {
		Expire int64 `json:"expire"`
	}
	if err := s.api.Get(ctx, path, nil, &tok); err != nil {
		if pve.NotFound(err) {
			a.info("IaC token not found (skipped)")
			return nil
		}
		return err
	}
	if tok.Expire != 0 {
		a.info("IaC token expires %s", time.Unix(tok.Expire, 0).UTC().Format(time.DateOnly))
		return nil
	}
	exp := time.Now().Add(pve.TokenLifetime).Unix()
	if err := s.api.Put(ctx, path, url.Values{"expire": {strconv.FormatInt(exp, 10)}}); err != nil {
		return err
	}
	a.ok("IaC token now expires %s - renew it before (pvelabctl pve user --rotate, then the deploy secret)", time.Unix(exp, 0).UTC().Format(time.DateOnly))
	return nil
}

// applyFirewall arms a rollback timer first, then sets alias, ipsets,
// rules and options; only a successful probe with new connections stops
// the timer. The rollback switches the whole firewall off: the host is
// reachable again as before harden.
func (a *app) applyFirewall(ctx context.Context, s *session, plan *hardenPlan) error {
	a.step("Proxmox firewall (rollback in %s unless new connections work)", fwRollbackDelay)
	h := s.onHost()
	if err := h.quiet(ctx, "sh", "-c", "set -C; : > "+fwRollbackClaim); err != nil {
		return fmt.Errorf("another harden run is active or its rollback is pending (%s exists): wait %s and run harden again", fwRollbackClaim, fwRollbackDelay)
	}
	_ = h.quiet(ctx, "systemctl", "stop", fwRollbackUnit+".timer")
	_ = h.quiet(ctx, "systemctl", "reset-failed", fwRollbackUnit+".service", fwRollbackUnit+".timer")
	if err := h.quiet(ctx, "systemd-run", "--unit="+fwRollbackUnit, "--on-active="+strconv.Itoa(int(fwRollbackDelay.Seconds())),
		"/usr/bin/flock", fwLock, "/bin/sh", "-c", "rm "+fwRollbackClaim+" && exec /usr/bin/pvesh set /cluster/firewall/options --enable 0"); err != nil {
		_ = h.quiet(ctx, "rm", "-f", fwRollbackClaim)
		return fmt.Errorf("rollback timer: %w", err)
	}
	// claim cancels the rollback; false: the rollback already acted.
	claim := func() bool {
		ok, err := h.test(ctx, "rm", fwRollbackClaim)
		_ = h.quiet(ctx, "systemctl", "stop", fwRollbackUnit+".timer")
		return err == nil && ok
	}
	if err := a.reconcileFirewall(ctx, s, plan); err != nil {
		// A rerun on a protected host must not end with the firewall
		// switched off: still reachable means no rollback is needed.
		// The probe must see the partial state that will stay, not the
		// previous rules: wait until pve-firewall applied it.
		if werr := waitFirewallApplied(ctx, h); werr == nil && a.probeHost(ctx, s.host, true) == nil && claim() {
			return fmt.Errorf("%w (the host is still reachable: rollback cancelled, firewall left as it is - run harden again)", err)
		}
		return fmt.Errorf("%w - the firewall switches itself off in %s", err, fwRollbackDelay)
	}
	if !claim() {
		return errors.New("the rollback already switched the firewall off (slow run): run harden again")
	}
	a.ok("firewall active: SSH/web UI from the VPN%s, API from the runner", map[bool]string{true: " and " + EnvAdminAllowedSources, false: ""}[len(plan.admin) > 0])
	return nil
}

// waitFirewallApplied waits until pve-firewall runs and has no pending
// changes (it compiles the configuration every few seconds).
func waitFirewallApplied(ctx context.Context, h ctr) error {
	deadline := time.Now().Add(fwApplyTimeout)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
		}
		out, err := h.output(ctx, "pve-firewall", "status")
		if err == nil && strings.Contains(out, "running") && !strings.Contains(out, "pending changes") {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("pve-firewall did not apply the changes within %s (status: %q)", fwApplyTimeout, strings.TrimSpace(out))
		}
	}
}

// reconcileFirewall sets alias, ipsets, rules and options, then checks
// new connections.
func (a *app) reconcileFirewall(ctx context.Context, s *session, plan *hardenPlan) error {
	h := s.onHost()
	// Proxmox always adds local_network to the management ipset; without
	// an alias that is the auto-detected network - here the public WAN
	// subnet. Pin it to the host's own LAN address.
	if err := syncAlias(ctx, s.api, aliasLocalNetwork, plan.localNetwork()); err != nil {
		return fmt.Errorf("alias %s: %w", aliasLocalNetwork, err)
	}
	for name, want := range plan.ipsets() {
		if err := syncIPSet(ctx, s.api, name, want); err != nil {
			return fmt.Errorf("ipset %s: %w", name, err)
		}
	}
	if err := syncRules(ctx, s.api, s.node, plan.rules()); err != nil {
		return err
	}
	if err := s.api.Put(ctx, "/nodes/"+s.node+"/firewall/options", url.Values{
		"enable": {"1"}, "tcpflags": {"1"}, "nosmurfs": {"1"},
	}); err != nil {
		return err
	}
	// Under the rollback's lock and only while the rollback has not acted:
	// otherwise the firewall would be on without a pending rollback.
	if err := h.quiet(ctx, "/usr/bin/flock", fwLock, "/bin/sh", "-c",
		"test -e "+fwRollbackClaim+" && exec /usr/bin/pvesh set /cluster/firewall/options --enable 1 --policy_in DROP --policy_out ACCEPT"); err != nil {
		return fmt.Errorf("enable the firewall (or the rollback already ran): %w", err)
	}
	if err := waitFirewallApplied(ctx, h); err != nil {
		return err
	}
	if err := a.probeHost(ctx, s.host, true); err != nil {
		return fmt.Errorf("host not reachable with the new firewall rules: %w", err)
	}
	return nil
}

// syncAlias makes the cluster alias name point to cidr.
func syncAlias(ctx context.Context, api *pve.Client, name string, cidr netip.Prefix) error {
	var cur struct {
		CIDR string `json:"cidr"`
	}
	err := api.Get(ctx, "/cluster/firewall/aliases/"+name, nil, &cur)
	switch {
	case pve.NotFound(err):
		return api.Post(ctx, "/cluster/firewall/aliases", url.Values{
			"name": {name}, "cidr": {cidrOf(cidr)}, "comment": {ruleMarker + " managed by pvelabctl pve harden"},
		}, nil)
	case err != nil:
		return err
	case aliasCIDREqual(cur.CIDR, cidr):
		return nil
	}
	return api.Put(ctx, "/cluster/firewall/aliases/"+name, url.Values{
		"cidr": {cidrOf(cidr)}, "comment": {ruleMarker + " managed by pvelabctl pve harden"},
	})
}

func aliasCIDREqual(have string, want netip.Prefix) bool {
	return have == cidrOf(want) || have == want.String()
}

// syncIPSet makes the cluster ipset name hold exactly want.
func syncIPSet(ctx context.Context, api *pve.Client, name string, want []netip.Prefix) error {
	var sets []struct {
		Name string `json:"name"`
	}
	if err := api.Get(ctx, "/cluster/firewall/ipset", nil, &sets); err != nil {
		return err
	}
	if !slices.ContainsFunc(sets, func(x struct {
		Name string `json:"name"`
	}) bool {
		return x.Name == name
	}) {
		if err := api.Post(ctx, "/cluster/firewall/ipset", url.Values{"name": {name}, "comment": {ruleMarker + " managed by pvelabctl pve harden"}}, nil); err != nil {
			return err
		}
	}
	var have []ipsetEntry
	if err := api.Get(ctx, "/cluster/firewall/ipset/"+name, nil, &have); err != nil {
		return err
	}
	wanted := map[string]bool{}
	for _, p := range want {
		wanted[cidrOf(p)] = true
	}
	present := map[string]bool{}
	for _, e := range have {
		// A nomatch entry excludes its addresses: replace it.
		if wanted[e.CIDR] && !e.excluded() {
			present[e.CIDR] = true
		} else {
			if err := api.Delete(ctx, "/cluster/firewall/ipset/"+name+"/"+url.PathEscape(e.CIDR), nil); err != nil {
				return err
			}
		}
	}
	for c := range wanted {
		if !present[c] {
			if err := api.Post(ctx, "/cluster/firewall/ipset/"+name, url.Values{"cidr": {c}}, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// ipsetEntry is an entry of a cluster ipset as the API lists it.
type ipsetEntry struct {
	CIDR    string `json:"cidr"`
	NoMatch any    `json:"nomatch"`
}

func (e ipsetEntry) excluded() bool {
	return e.NoMatch != nil && fmt.Sprint(e.NoMatch) != "0" && fmt.Sprint(e.NoMatch) != "false"
}

// cidrOf writes host routes the way Proxmox lists them (without /32).
func cidrOf(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// fwRuleState is a node rule as the API lists it.
type fwRuleState struct {
	Pos     int    `json:"pos"`
	Comment string `json:"comment"`
	Source  string `json:"source"`
	Proto   string `json:"proto"`
	Dport   string `json:"dport"`
	Action  string `json:"action"`
	Type    string `json:"type"`
	Enable  int    `json:"enable"`
	// Further traffic-matching fields: must be empty on managed rules.
	Dest  string `json:"dest"`
	Sport string `json:"sport"`
	Macro string `json:"macro"`
	Iface string `json:"iface"`
	ICMP  string `json:"icmp-type"`
}

// pvelabRulesMatch reports whether the rules marked [pvelab] are exactly
// want, enabled, at the top of the list and in order.
func pvelabRulesMatch(have []fwRuleState, want []firewallRule) bool {
	i := 0
	for _, r := range have {
		if !strings.HasPrefix(r.Comment, ruleMarker) {
			continue
		}
		if i >= len(want) || r.Pos != i || r.Source != want[i].source || r.Proto != want[i].proto || r.Dport != want[i].dport ||
			r.Comment != want[i].comment || r.Action != want[i].action || r.Type != "in" || r.Enable != 1 ||
			r.Dest != "" || r.Sport != "" || r.Macro != "" || r.Iface != "" || r.ICMP != "" {
			return false
		}
		i++
	}
	return i == len(want)
}

// syncRules replaces the node rules marked [pvelab] with want (in order,
// before other rules).
func syncRules(ctx context.Context, api *pve.Client, node string, want []firewallRule) error {
	base := "/nodes/" + node + "/firewall/rules"
	var have []fwRuleState
	if err := api.Get(ctx, base, nil, &have); err != nil {
		return err
	}
	if pvelabRulesMatch(have, want) {
		return nil
	}
	var own []int
	for _, r := range have {
		if strings.HasPrefix(r.Comment, ruleMarker) {
			own = append(own, r.Pos)
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(own)))
	for _, pos := range own {
		if err := api.Delete(ctx, base+"/"+strconv.Itoa(pos), nil); err != nil {
			return err
		}
	}
	// Proxmox inserts every new rule at position 0: insert in reverse.
	// DROP rules are created disabled and enabled at the end, so a failed
	// insert leaves the access rules without the DROP (open), never a DROP
	// without them.
	for j := len(want) - 1; j >= 0; j-- {
		r := want[j]
		enable := "1"
		if r.action == "DROP" {
			enable = "0"
		}
		v := url.Values{
			"type": {"in"}, "action": {r.action}, "enable": {enable},
			"proto": {r.proto}, "dport": {r.dport}, "comment": {r.comment},
		}
		if r.source != "" {
			v.Set("source", r.source)
		}
		if err := api.Post(ctx, base, v, nil); err != nil {
			return err
		}
	}
	for j, r := range want {
		if r.action != "DROP" {
			continue
		}
		if err := api.Put(ctx, base+"/"+strconv.Itoa(j), url.Values{"enable": {"1"}}); err != nil {
			return err
		}
	}
	return nil
}
