package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/benascode/proxmox-homelab-services/go/internal/config"
	"github.com/benascode/proxmox-homelab-services/go/internal/pve"
	"github.com/benascode/proxmox-homelab-services/go/internal/sshx"
)

const (
	iacUser  = "iac@pve"
	iacRole  = "IaCRole"
	iacToken = "iac-token"
	// metricServerID is the name of the OpenTelemetry metric server entry.
	metricServerID = "otel-gateway"
)

func (a *app) pveCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "pve",
		Short: "Prepare the Proxmox host",
	}
	cmd.AddCommand(
		a.simple("ssh-key", "Create ~/.ssh/iac and authorize it on the host (password login once)", a.runSSHKey),
		a.userCommand(),
		a.simple("bridges", "Create the bridges from network.bridges and apply them", a.runBridges),
		a.simple("vm-template", "Build the Debian 13 cloud-init VM template", a.runVMTemplate),
		a.simple("lxc-template", "Download the latest Debian 13 LXC template", a.runLXCTemplate),
		a.opnsenseCommand(),
		a.runnerCommand(),
		a.simple("opnsense-eject", "Detach and delete the OPNsense config ISO after the import", a.runOPNsenseEject),
		a.runnerRegisterCommand(),
		a.simple("runner-ca", "Trust the Proxmox root CA in the runner container (TLS check of the API)", a.runRunnerCA),
		a.simple("state-db", "Install PostgreSQL for the OpenTofu state in the runner container (idempotent)", a.runStateDB),
		a.hardenCommand(),
		a.simple("backup-job", "Create or update the vzdump job for the runner and Vault (declaration: backup)", a.runBackupJob),
		a.simple("teardown", "Destroy everything the lab created on the host", a.runTeardown),
		a.setupCommand(),
	)
	return cmd
}

func (a *app) simple(use, short string, run func(ctx context.Context) error) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			defer a.closeSession()
			return run(cmd.Context())
		},
	}
}

func (a *app) closeSession() {
	if a.sess != nil {
		a.sess.Close()
		a.sess = nil
	}
}

func (a *app) setupCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "setup",
		Short: "Run user, bridges, lxc-template, vm-template and opnsense in order",
		Long: `Runs the host preparation up to the firewall (its config is imported
automatically). The runner is the next step: "pvelabctl pve runner".`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			defer a.closeSession()
			ctx := cmd.Context()
			// The last step needs the OPNsense values: fail before the
			// first change on the host.
			if _, err := config.OPNsenseValuesFromEnv(); err != nil {
				return fmt.Errorf("OPNsense values: %w", err)
			}
			s, err := a.session(ctx)
			if err != nil {
				return err
			}
			// Several steps need SSH: fail before the first change.
			if _, err := s.SSH(ctx); err != nil {
				return fmt.Errorf("%w (authorize the key first: pvelabctl pve ssh-key)", err)
			}
			a.info("node %s", s.node)
			for _, step := range []func(context.Context) error{
				a.runUser, a.runBridges, a.runLXCTemplate, a.runVMTemplate, a.runOPNsense,
			} {
				if err := step(ctx); err != nil {
					return err
				}
			}
			fmt.Fprintln(a.out, "\nNext: \"pvelabctl pve runner\", the first deploy, then \"pvelabctl pve harden\".")
			return nil
		},
	}
}

// --- ssh-key -----------------------------------------------------------------

func (a *app) runSSHKey(ctx context.Context) error {
	infra, err := a.loadInfra()
	if err != nil {
		return err
	}
	host := a.opts.host
	if host == "" {
		host = infra.Proxmox.Host
	}
	if host == "" {
		return errNoHost
	}
	a.step("Preparing SSH key %s", a.opts.sshKey)
	pub, created, err := sshx.EnsureKey(a.opts.sshKey, "iac")
	if err != nil {
		return err
	}
	if created {
		a.ok("generated new ed25519 key")
	} else {
		a.info("key exists")
	}
	c, err := a.dialSSH(ctx, host, true)
	if err != nil {
		return err
	}
	defer c.Close()
	added, err := c.AuthorizeKey(ctx, pub)
	if err != nil {
		return err
	}
	if added {
		a.ok("key authorized for %s@%s", a.opts.sshUser, host)
	} else {
		a.info("key already authorized")
	}
	node, err := c.Run(ctx, "hostname -s", nil, nil)
	if err != nil {
		return err
	}
	a.info("node %s", strings.TrimSpace(string(node)))
	return nil
}

// --- user --------------------------------------------------------------------

func (a *app) userCommand() *cobra.Command {
	cmd := a.simple("user", "Create the IaC role, user and API token for OpenTofu (existing token is kept)", a.runUser)
	cmd.Flags().BoolVar(&a.rotateToken, "rotate", false, "replace the API token (the old secret stops working)")
	return cmd
}

func (a *app) runUser(ctx context.Context) error {
	s, err := a.session(ctx)
	if err != nil {
		return err
	}
	// The runner reaches the API on the host's LAN address (host
	// firewall): the certificate must contain it. Done before the token,
	// so a failure here cannot lose a new one-time secret.
	apiHost := s.host
	if lan, err := hostLANAddress(a.infra); err != nil {
		a.warn("%v - PM_API_URL uses the public address", err)
	} else if _, err := s.SSH(ctx); err != nil {
		a.warn("no SSH (%v): run \"pvelabctl pve harden\" before the first deploy (API certificate for %s)", err, lan)
		apiHost = lan.String()
	} else if err := a.ensureAPICert(ctx, s, lan); err != nil {
		return err
	} else {
		apiHost = lan.String()
	}
	a.step("Configuring role %s, user %s and token %s", iacRole, iacUser, iacToken)
	if err := s.api.EnsureRole(ctx, iacRole, pve.IaCPrivileges); err != nil {
		return err
	}
	tok, err := s.api.EnsureUserWithToken(ctx, iacUser, iacRole, iacToken, a.rotateToken)
	if err != nil {
		return err
	}
	if tok == (pve.Token{}) {
		a.ok("token %s!%s exists - the PM_API_* values in CI stay valid (\"pve user --rotate\" replaces it); PM_API_URL: https://%s:8006/api2/json", iacUser, iacToken, apiHost)
		return nil
	}
	if tok.ID == "" || tok.Secret == "" {
		return fmt.Errorf("the API returned no token")
	}
	a.ok("API token created - store these values as CI secrets (shown once):")
	fmt.Fprintln(a.out, strings.Repeat("-", 80))
	fmt.Fprintf(a.out, "PM_API_URL:          https://%s:8006/api2/json\n", apiHost)
	fmt.Fprintf(a.out, "PM_API_TOKEN_ID:     %s\n", tok.ID)
	fmt.Fprintf(a.out, "PM_API_TOKEN_SECRET: %s\n", tok.Secret)
	fmt.Fprintln(a.out, strings.Repeat("-", 80))
	return nil
}

// --- bridges -----------------------------------------------------------------

func (a *app) runBridges(ctx context.Context) error {
	s, err := a.session(ctx)
	if err != nil {
		return err
	}
	a.step("Creating network bridges")
	existing, err := s.api.Networks(ctx, s.node)
	if err != nil {
		return err
	}
	have := map[string]pve.NetworkIface{}
	for _, n := range existing {
		have[n.Iface] = n
	}
	// Apply when a bridge was created now or is still pending from an
	// interrupted run.
	apply := false
	for _, b := range a.infra.Network.Bridges {
		if n, ok := have[b.Name]; ok {
			a.info("%s exists (skipped)", b.Name)
			if n.CIDR != b.Address {
				a.warn("%s has address %q, declared is %q - fix it in the Proxmox network settings", b.Name, n.CIDR, b.Address)
			}
			apply = apply || n.Active != 1
			continue
		}
		if err := s.api.CreateBridge(ctx, s.node, pve.Bridge{
			Name: b.Name, CIDR: b.Address, Gateway: b.Gateway, Ports: b.Ports, Comment: bridgeComment(b.Comment),
		}); err != nil {
			return fmt.Errorf("create %s: %w", b.Name, err)
		}
		a.ok("%s created (%s)", b.Name, orNone(b.Address))
		apply = true
	}
	if !apply {
		return nil
	}
	if err := s.api.ApplyNetwork(ctx, s.node); err != nil {
		return fmt.Errorf("apply network configuration: %w", err)
	}
	a.ok("network configuration applied")
	return nil
}

// bridgeMarker tags the bridges this tool created; teardown removes only
// those, never a bridge that existed before.
const bridgeMarker = "[pvelab]"

func bridgeComment(c string) string {
	return strings.TrimSpace(c + " " + bridgeMarker)
}

func ownBridge(n pve.NetworkIface) bool {
	return strings.Contains(n.Comments, bridgeMarker)
}

func orNone(s string) string {
	if s == "" {
		return "layer 2 only"
	}
	return s
}

// --- lxc-template ------------------------------------------------------------

func (a *app) runLXCTemplate(ctx context.Context) error {
	s, err := a.session(ctx)
	if err != nil {
		return err
	}
	infra := a.infra
	a.step("Providing the latest %s LXC template", infra.Templates.LXCPrefix)
	// The appliance index is a cached file; refreshing it has no API.
	if err := s.onHost().quiet(ctx, "pveam", "update"); err != nil {
		a.warn("could not refresh the appliance index (%v) - using the cached one", err)
	}
	apps, err := s.api.Appliances(ctx, s.node)
	if err != nil {
		return err
	}
	tmpl := latestAppliance(apps, infra.Templates.LXCPrefix)
	if tmpl == "" {
		return fmt.Errorf("no %s amd64 template in the appliance index", infra.Templates.LXCPrefix)
	}
	volid := infra.Proxmox.FileStorage + ":vztmpl/" + tmpl
	present, err := s.volumeExists(ctx, infra.Proxmox.FileStorage, "vztmpl", volid)
	if err != nil {
		return err
	}
	if present {
		a.info("%s already downloaded", tmpl)
	} else {
		if err := s.api.DownloadAppliance(ctx, s.node, infra.Proxmox.FileStorage, tmpl); err != nil {
			return err
		}
		a.ok("downloaded %s", tmpl)
	}
	return a.report(infra.SyncLXCTemplate(volid, infra.Templates.LXCPrefix))
}

// latestAppliance picks the newest amd64 system template with the prefix.
func latestAppliance(apps []pve.Appliance, prefix string) string {
	var names []string
	for _, ap := range apps {
		if ap.Section == "system" && strings.HasPrefix(ap.Template, prefix+"_") &&
			strings.Contains(ap.Template, "_amd64.") {
			names = append(names, ap.Template)
		}
	}
	if len(names) == 0 {
		return ""
	}
	sort.Slice(names, func(i, j int) bool { return versionLess(names[i], names[j]) })
	return names[len(names)-1]
}

func (s *session) volumeExists(ctx context.Context, storage, content, volid string) (bool, error) {
	items, err := s.api.ListContent(ctx, s.node, storage, content)
	if err != nil {
		return false, err
	}
	for _, it := range items {
		if it.VolID == volid {
			return true, nil
		}
	}
	return false, nil
}

// --- vm-template -------------------------------------------------------------

func (a *app) runVMTemplate(ctx context.Context) error {
	s, err := a.session(ctx)
	if err != nil {
		return err
	}
	infra := a.infra
	name := infra.Templates.VMName
	a.step("Building VM template %s", name)

	if id, err := s.templateID(ctx, name); err != nil {
		return err
	} else if id > 0 {
		a.info("template %s already exists as VM %d", name, id)
		return a.report(infra.SyncVMTemplate(id))
	}

	imageSource, imagePath, cleanup, err := a.fetchVMImage(ctx, s)
	if err != nil {
		return err
	}
	defer cleanup()
	a.step("Injecting qemu-guest-agent into the image (SSH)")
	h := s.onHost("DEBIAN_FRONTEND=noninteractive")
	if ok, err := h.test(ctx, "test", "-x", "/usr/bin/virt-customize"); err != nil {
		return err
	} else if !ok {
		if err := h.run(ctx, "apt-get", "install", "-y", "-q", "libguestfs-tools"); err != nil {
			return err
		}
	}
	if err := h.run(ctx, "virt-customize", "-q", "-a", imagePath, "--install", "qemu-guest-agent",
		"--run-command", "systemctl enable qemu-guest-agent", "--truncate", "/etc/machine-id"); err != nil {
		return err
	}

	keys, err := s.iacKeys(ctx)
	if err != nil {
		return err
	}
	vmid, err := s.api.NextID(ctx)
	if err != nil {
		return err
	}
	topo, err := infra.Topology()
	if err != nil {
		return err
	}
	storage := infra.Proxmox.VMStorage
	// The static address of every clone comes from OpenTofu (declaration;
	// no DHCP in the lab): the template has no ipconfig.
	params := url.Values{
		"vmid":         {itoa(vmid)},
		"name":         {name},
		"memory":       {"2048"},
		"cores":        {"2"},
		"net0":         {"virtio,bridge=" + topo.LANBridge},
		"scsihw":       {"virtio-scsi-pci"},
		"scsi0":        {storage + ":0,import-from=" + imageSource},
		"ide2":         {storage + ":cloudinit"},
		"boot":         {"order=scsi0"},
		"serial0":      {"socket"},
		"vga":          {"serial0"},
		"agent":        {"enabled=1"},
		"ciuser":       {"debian"},
		"searchdomain": {topo.Domain},
		"nameserver":   {"1.1.1.1 8.8.8.8"},
		"ostype":       {"l26"},
	}
	if keys != "" {
		// The API expects the key list URL-encoded (with %20 for spaces).
		params.Set("sshkeys", strings.ReplaceAll(url.QueryEscape(keys+"\n"), "+", "%20"))
	}
	a.step("Creating VM %d and importing the disk", vmid)
	if err := s.api.Task(ctx, "POST", s.node, "/nodes/"+s.node+"/qemu", params); err != nil {
		return err
	}
	if err := s.api.Task(ctx, "POST", s.node, fmt.Sprintf("/nodes/%s/qemu/%d/template", s.node, vmid), nil); err != nil {
		return err
	}
	a.ok("template %d (%s) created with qemu-guest-agent", vmid, name)
	return a.report(infra.SyncVMTemplate(vmid))
}

// fetchVMImage downloads the cloud image. With "import" content on the
// file storage it uses the download API, otherwise curl into a private
// temporary directory (importing from an absolute path needs root@pam).
// It returns the import-from source and the path on the host.
func (a *app) fetchVMImage(ctx context.Context, s *session) (string, string, func(), error) {
	infra := a.infra
	src := infra.Templates.VMImageURL
	file := infra.Templates.VMName + ".qcow2"
	hasImport, err := s.api.StorageHasContent(ctx, infra.Proxmox.FileStorage, "import")
	if err != nil {
		return "", "", nil, err
	}
	bg := context.WithoutCancel(ctx)
	if hasImport {
		volid := infra.Proxmox.FileStorage + ":import/" + file
		if err := s.api.Task(ctx, "POST", s.node,
			"/nodes/"+s.node+"/storage/"+infra.Proxmox.FileStorage+"/download-url",
			url.Values{"content": {"import"}, "filename": {file}, "url": {src}}); err != nil {
			return "", "", nil, fmt.Errorf("download %s: %w", src, err)
		}
		cleanup := func() {
			if err := s.api.DeleteVolume(bg, s.node, volid); err != nil {
				a.warn("could not remove %s: %v", volid, err)
			}
		}
		path, err := s.onHost().output(ctx, "pvesm", "path", volid)
		if err != nil {
			cleanup()
			return "", "", nil, err
		}
		a.ok("image downloaded to %s", volid)
		return volid, path, cleanup, nil
	}
	a.info("storage %s has no import content - downloading over SSH", infra.Proxmox.FileStorage)
	dir, err := s.onHost().output(ctx, "mktemp", "-d", "/var/tmp/pvelab-image.XXXXXX")
	if err != nil {
		return "", "", nil, err
	}
	cleanup := func() { _ = s.onHost().quiet(bg, "rm", "-rf", dir) }
	path := dir + "/" + file
	if err := s.onHost().run(ctx, "curl", "-fsSL", "--retry", "3", "-o", path, src); err != nil {
		cleanup()
		return "", "", nil, err
	}
	a.ok("image downloaded to %s", path)
	return path, path, cleanup, nil
}

// templateID returns the VMID of the VM template with the name, or 0.
func (s *session) templateID(ctx context.Context, name string) (int, error) {
	guests, err := s.api.Guests(ctx)
	if err != nil {
		return 0, err
	}
	id := 0
	for _, g := range guests {
		if g.Type == "qemu" && g.Name == name && g.Template == 1 && g.Node == s.node {
			if id != 0 {
				return 0, fmt.Errorf("several VM templates named %s on node %s (%d, %d)", name, s.node, id, g.VMID)
			}
			id = g.VMID
		}
	}
	return id, nil
}

// --- teardown ----------------------------------------------------------------

// teardownPreflight refuses a teardown that would cut its own connection:
// it removes OPNsense (the VPN) and the LAN bridge.
func teardownPreflight(ctx context.Context, api *pve.Client, infra *config.Infrastructure, host, node string) error {
	// A host name counts with every address it resolves to.
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip}
	} else {
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return fmt.Errorf("resolve %s: %w", host, err)
		}
		addrs = ips
	}
	for _, ip := range addrs {
		ip = ip.Unmap()
		for _, b := range infra.Network.Bridges {
			if pr, err := netip.ParsePrefix(b.Address); err == nil && pr.Masked().Contains(ip) {
				return fmt.Errorf("this connection uses %s (%s) on bridge %s, which the teardown removes (with OPNsense and the VPN): connect to the public address of the host (from %s) instead", host, ip, b.Name, EnvAdminAllowedSources)
			}
		}
	}
	var opts map[string]any
	if err := api.Get(ctx, "/cluster/firewall/options", nil, &opts); err != nil {
		return err
	}
	if fmt.Sprint(opts["enable"]) != "1" {
		return nil
	}
	// The node firewall off: the cluster rules do not apply to the host.
	var nodeOpts map[string]any
	if err := api.Get(ctx, "/nodes/"+node+"/firewall/options", nil, &nodeOpts); err != nil {
		return err
	}
	if fmt.Sprint(nodeOpts["enable"]) == "0" {
		return nil
	}
	// Only the managed DROP of harden closes the public management path;
	// without it the host has its own rules.
	var rules []fwRuleState
	if err := api.Get(ctx, "/nodes/"+node+"/firewall/rules", nil, &rules); err != nil {
		return err
	}
	if !slices.ContainsFunc(rules, func(r fwRuleState) bool {
		return strings.HasPrefix(r.Comment, ruleMarker) && r.Action == "DROP" && r.Enable == 1
	}) {
		return nil
	}
	var admin []struct {
		CIDR string `json:"cidr"`
	}
	if err := api.Get(ctx, "/cluster/firewall/ipset/"+ipsetAdmin, nil, &admin); err != nil && !pve.NotFound(err) {
		return err
	}
	if len(admin) == 0 {
		return fmt.Errorf("the host firewall only allows the VPN, which the teardown removes: set %s and run \"pvelabctl pve harden\" first, or switch the firewall off (pvesh set /cluster/firewall/options --enable 0)", EnvAdminAllowedSources)
	}
	return nil
}

func (a *app) runTeardown(ctx context.Context) error {
	s, err := a.session(ctx)
	if err != nil {
		return err
	}
	infra := a.infra
	fmt.Fprintln(a.errOut, "=== TEARDOWN: destroys all lab resources on", s.host, "===")
	if err := teardownPreflight(ctx, s.api, infra, s.host, s.node); err != nil {
		return err
	}
	if !a.confirm("Are you sure you want to continue?") {
		return errAborted
	}

	a.step("Destroying guests")
	guests, err := s.api.Guests(ctx)
	if err != nil {
		return err
	}
	for _, g := range teardownGuests(infra, s.node, guests, a.warn) {
		if err := s.api.DestroyGuest(ctx, g); err != nil {
			return err
		}
		a.ok("%s %d (%s) destroyed", g.Type, g.VMID, g.Name)
	}

	a.step("Removing bridges")
	nets, err := s.api.Networks(ctx, s.node)
	if err != nil {
		return err
	}
	have := map[string]pve.NetworkIface{}
	for _, n := range nets {
		have[n.Iface] = n
	}
	removed := false
	for _, b := range infra.Network.Bridges {
		n, ok := have[b.Name]
		if !ok {
			continue
		}
		if !ownBridge(n) {
			a.warn("%s was not created by pvelabctl (no %s in its comment) - kept", b.Name, bridgeMarker)
			continue
		}
		if err := s.api.DeleteIface(ctx, s.node, b.Name); err != nil {
			return err
		}
		a.ok("%s removed", b.Name)
		removed = true
	}
	if removed {
		if err := s.api.ApplyNetwork(ctx, s.node); err != nil {
			return err
		}
	}

	a.step("Removing IaC user and role")
	for _, f := range []struct {
		name string
		fn   func(context.Context, string) (bool, error)
		arg  string
	}{{"user", s.api.DeleteUser, iacUser}, {"role", s.api.DeleteRole, iacRole}} {
		done, err := f.fn(ctx, f.arg)
		if err != nil {
			return err
		}
		if done {
			a.ok("%s %s deleted", f.name, f.arg)
		}
	}

	a.step("Removing ISO, templates and imports")
	items, err := s.api.ListContent(ctx, s.node, infra.Proxmox.FileStorage, "")
	if err != nil {
		return err
	}
	// Only the exact volumes the lab uses: the config ISO, the LXC
	// template(s) the declaration references and the VM image import.
	owned := map[string]bool{
		infra.Proxmox.FileStorage + ":iso/" + opnsenseISO:                          true,
		infra.Proxmox.FileStorage + ":import/" + infra.Templates.VMName + ".qcow2": true,
	}
	for _, ct := range infra.Containers {
		owned[ct.Template] = true
	}
	for _, it := range items {
		if owned[it.VolID] {
			if err := s.api.DeleteVolume(ctx, s.node, it.VolID); err != nil {
				return err
			}
			a.ok("%s removed", it.VolID)
		}
	}

	a.step("Removing the backup job")
	if done, err := s.api.DeleteBackupJob(ctx, backupJobID, bridgeMarker); errors.Is(err, pve.ErrForeignBackupJob) {
		a.warn("%v", err)
	} else if err != nil {
		return err
	} else if done {
		a.ok("backup job %s removed (existing backups stay on the storage)", backupJobID)
	}

	a.step("Removing the metric server")
	if done, err := s.api.DeleteMetricServer(ctx, metricServerID); err != nil {
		return err
	} else if done {
		a.ok("metric server %s removed", metricServerID)
	}
	fmt.Fprintln(a.out, "[OK] Teardown complete.")
	fmt.Fprintln(a.out, "    The SSH key authorized by \"pve ssh-key\" stays on the host for rebuilds;")
	fmt.Fprintln(a.out, "    remove it from /root/.ssh/authorized_keys there if no longer needed.")
	return nil
}

// teardownGuests selects the lab's guests on node: declared VMIDs whose
// name matches the declaration, then the VM templates (linked clones must
// go before their base template). Guests with a declared VMID but another
// name are left alone.
func teardownGuests(infra *config.Infrastructure, node string, guests []pve.Guest, warn func(string, ...any)) []pve.Guest {
	declared := map[int]string{infra.Runner.VMID: infra.Runner.Hostname, infra.OPNsense.VMID: infra.OPNsense.Name}
	for _, ct := range infra.Containers {
		declared[ct.VMID] = ct.Hostname
	}
	for _, vm := range infra.VirtualMachines {
		declared[vm.VMID] = vm.Hostname
	}
	var guestsFirst, templates []pve.Guest
	for _, g := range guests {
		if g.Node != node {
			continue
		}
		if g.Type == "qemu" && g.Template == 1 && g.Name == infra.Templates.VMName {
			templates = append(templates, g)
			continue
		}
		name, ok := declared[g.VMID]
		if !ok {
			continue
		}
		if g.Name != name {
			warn("%s %d is %q, not %q - left alone", g.Type, g.VMID, g.Name, name)
			continue
		}
		guestsFirst = append(guestsFirst, g)
	}
	return append(guestsFirst, templates...)
}

// report prints the changes a config sync made.
func (a *app) report(changes []config.Change, err error) error {
	if err != nil {
		return err
	}
	if len(changes) == 0 {
		a.info("%s already up to date", a.infra.Path())
	}
	seen := map[string]bool{}
	for _, c := range changes {
		key := c.Field + c.New
		if seen[key] {
			continue
		}
		seen[key] = true
		a.ok("%s: %s -> %s", a.infra.Path(), c.Field, c.New)
	}
	if len(changes) > 0 && a.infra.Builtin() {
		a.warn("not saved - set these values in %s in the repository and commit them", config.DefaultPath)
	}
	return nil
}

func itoa(i int) string { return fmt.Sprint(i) }
