package cli

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/benascode/proxmox-homelab-services/go/internal/config"
	"github.com/benascode/proxmox-homelab-services/go/internal/pve"
	"github.com/spf13/cobra"
)

const (
	opnsenseISO      = "opnsense-config.iso"
	opnsenseReleases = "https://pkg.opnsense.org/releases/"
	opnsenseWorkDir  = "/var/tmp/pvelab-opnsense"
)

var (
	releaseDirRe = regexp.MustCompile(`href="([0-9]+\.[0-9]+)/"`)
	nanoImageRe  = regexp.MustCompile(`href="(OPNsense-[0-9.]+-nano-amd64\.img\.bz2)"`)
)

// resolveOPNsense returns the URL of the newest Nano image. Only the
// latest point release per series stays online, so it is looked up
// instead of pinned.
func resolveOPNsense(ctx context.Context, base string, client *http.Client) (string, error) {
	index, err := fetch(ctx, client, base)
	if err != nil {
		return "", err
	}
	var series []string
	for _, m := range releaseDirRe.FindAllStringSubmatch(index, -1) {
		series = append(series, m[1])
	}
	if len(series) == 0 {
		return "", fmt.Errorf("no release series found at %s", base)
	}
	sort.Slice(series, func(i, j int) bool { return versionLess(series[i], series[j]) })
	latest := series[len(series)-1]
	dir, err := fetch(ctx, client, base+latest+"/")
	if err != nil {
		return "", err
	}
	var images []string
	for _, m := range nanoImageRe.FindAllStringSubmatch(dir, -1) {
		images = append(images, m[1])
	}
	if len(images) == 0 {
		return "", fmt.Errorf("no nano image in %s%s/", base, latest)
	}
	sort.Slice(images, func(i, j int) bool { return versionLess(images[i], images[j]) })
	return base + latest + "/" + images[len(images)-1], nil
}

func fetch(ctx context.Context, client *http.Client, u string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return string(b), err
}

func (a *app) runOPNsense(ctx context.Context) error {
	// WAN values and the root password are not in the repository; check
	// them before anything is changed on the host.
	values, err := config.OPNsenseValuesFromEnv()
	if err != nil {
		return err
	}
	s, err := a.session(ctx)
	if err != nil {
		return err
	}
	infra := a.infra
	opn := infra.OPNsense
	topo, err := infra.Topology()
	if err != nil {
		return err
	}
	a.step("Deploying OPNsense as VM %d", opn.VMID)

	if g, err := s.api.FindGuest(ctx, opn.VMID); err != nil {
		return err
	} else if g != nil {
		return fmt.Errorf("VMID %d already exists (%s) - destroy it first or change opnsense.vmid", opn.VMID, g.Name)
	}
	cfgXML, cfgSrc, err := infra.OPNsenseConfig()
	if err != nil {
		return fmt.Errorf("OPNsense config: %w", err)
	}
	if cfgXML, err = config.RenderOPNsense(cfgXML, values, infra); err != nil {
		return fmt.Errorf("OPNsense config %s: %w", cfgSrc, err)
	}
	a.info("OPNsense config: %s (WAN values and root password filled in)", cfgSrc)
	imageURL := a.opnsenseImage
	if imageURL == "" {
		imageURL, err = resolveOPNsense(ctx, opnsenseReleases, &http.Client{Timeout: 30 * time.Second})
		if err != nil {
			return fmt.Errorf("%w (pass --image-url to use a known image)", err)
		}
	}
	a.ok("Nano image: %s", imageURL)

	// No API for decompressing a .bz2 disk image or building an ISO: SSH.
	h := s.onHost()
	isoPath, err := h.output(ctx, "pvesm", "path", infra.Proxmox.FileStorage+":iso/"+opnsenseISO)
	if err != nil {
		return err
	}
	// Private work directory (mktemp: new, root-only), removed afterwards.
	work, err := h.output(ctx, "mktemp", "-d", opnsenseWorkDir+".XXXXXX")
	if err != nil {
		return err
	}
	bg := context.WithoutCancel(ctx)
	defer func() { _ = h.quiet(bg, "rm", "-rf", work) }()
	if err := h.quiet(ctx, "mkdir", "-p", work+"/build/conf"); err != nil {
		return err
	}
	if err := h.writeFile(ctx, work+"/build/conf/config.xml", cfgXML, 0o600); err != nil {
		return err
	}
	a.step("Building config ISO and unpacking the image (SSH)")
	// The ISO holds the root password hash and the WebGUI key: root-only
	// (created 0600 before genisoimage writes it), and removed again if a
	// later step fails.
	isoDone := false
	defer func() {
		if !isoDone {
			_ = h.quiet(bg, "rm", "-f", isoPath)
		}
	}()
	img := work + "/nano.img"
	for _, argv := range [][]string{
		{"install", "-m", "0600", "/dev/null", isoPath},
		{"genisoimage", "-quiet", "-V", "CONFIG", "-r", "-J", "-o", isoPath, work + "/build/"},
		{"chmod", "0600", isoPath},
		{"curl", "-fsSL", "--retry", "3", "-o", img + ".bz2", imageURL},
		{"bunzip2", "-f", img + ".bz2"},
		{"test", "-s", img},
	} {
		if err := h.run(ctx, argv...); err != nil {
			return err
		}
	}
	isoDone = true

	storage := infra.Proxmox.VMStorage
	params := map[string][]string{
		"vmid":   {itoa(opn.VMID)},
		"name":   {opn.Name},
		"memory": {itoa(opn.Memory)},
		"cores":  {itoa(opn.Cores)},
		// WAN, LAN, DMZ: vtnet0-2 in the OPNsense config.
		"net0":   {"virtio,bridge=" + topo.WANBridge},
		"net1":   {"virtio,bridge=" + topo.LANBridge},
		"net2":   {"virtio,bridge=" + topo.DMZBridge},
		"ostype": {"other"},
		// Console of the Nano image (config importer) and second console
		// of the imported config: pvelabctl answers the importer there;
		// "qm terminal" opens it.
		"serial0": {"socket"},
		// Gateway of LAN/DMZ: starts first after a host reboot.
		"onboot":  {"1"},
		"startup": {"order=1,up=30"},
		"scsihw":  {"virtio-scsi-pci"},
		// Absolute import paths need root@pam (ticket or pvesh as root).
		"scsi0": {storage + ":0,import-from=" + work + "/nano.img"},
		"ide2":  {infra.Proxmox.FileStorage + ":iso/" + opnsenseISO + ",media=cdrom"},
		"boot":  {"order=scsi0"},
	}
	a.step("Creating VM %d and importing the disk", opn.VMID)
	if err := s.api.Task(ctx, "POST", s.node, "/nodes/"+s.node+"/qemu", params); err != nil {
		return err
	}
	if err := s.api.Task(ctx, "PUT", s.node, fmt.Sprintf("/nodes/%s/qemu/%d/resize", s.node, opn.VMID),
		map[string][]string{"disk": {"scsi0"}, "size": {fmt.Sprintf("%dG", opn.DiskSize)}}); err != nil {
		return err
	}
	a.ok("OPNsense VM %d deployed, disk %d GB, config ISO attached", opn.VMID, opn.DiskSize)
	manual := fmt.Sprintf("    Import by hand: qm terminal %d (on the host), start the VM, press a key at the importer\n"+
		"    prompt and enter cd0; afterwards remove the ISO (it holds secrets): pvelabctl pve opnsense-eject", opn.VMID)
	if a.opnsenseManualImport {
		fmt.Fprintln(a.out, manual)
		return nil
	}

	a.step("Starting VM %d and importing the config (serial console)", opn.VMID)
	cl, err := s.SSH(ctx)
	if err != nil {
		return err
	}
	sock := fmt.Sprintf("/var/run/qemu-server/%d.serial0", opn.VMID)
	connect := func(ctx context.Context, in io.Reader, out io.Writer) error {
		// The socket appears when QEMU starts.
		_, err := cl.Run(ctx, "for i in $(seq 30); do [ -S "+sock+" ] && break; sleep 1; done; exec socat - UNIX-CONNECT:"+sock, in, out)
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	start := func(ctx context.Context) error {
		return s.api.Task(ctx, "POST", s.node, fmt.Sprintf("/nodes/%s/qemu/%d/status/start", s.node, opn.VMID), nil)
	}
	// Every interface of the config must come up with its address.
	wan, err := netip.ParseAddr(values.WANAddress)
	if err != nil {
		return fmt.Errorf("%s: %w", config.EnvOPNsenseWANAddress, err)
	}
	ifaces := []bannerIface{
		{"WAN", netip.PrefixFrom(wan, values.WANPrefix)},
		{"LAN", topo.LAN},
		{"DMZ", topo.DMZ},
	}
	if err := importOPNsenseConfig(ctx, connect, start, ifaces); err != nil {
		fmt.Fprintln(a.out, manual)
		return fmt.Errorf("config import: %w", err)
	}
	a.ok("configuration imported: WAN, LAN %s and DMZ %s are up", topo.LAN, topo.DMZ)

	// A clean shutdown writes the imported config to the disk (a hard
	// reset right after the import loses it); the second boot proves it.
	a.step("Restarting VM %d cleanly to keep the configuration", opn.VMID)
	base := fmt.Sprintf("/nodes/%s/qemu/%d/status", s.node, opn.VMID)
	if err := s.api.Task(ctx, "POST", s.node, base+"/shutdown", map[string][]string{"timeout": {"300"}}); err != nil {
		return fmt.Errorf("shut down VM %d: %w", opn.VMID, err)
	}
	// The ISO holds the root password hash and the GUI key.
	if err := a.runOPNsenseEject(ctx); err != nil {
		return err
	}
	if err := waitOPNsenseBanner(ctx, connect, start, ifaces); err != nil {
		return fmt.Errorf("VM %d did not come back with the imported configuration: %w", opn.VMID, err)
	}
	a.ok("OPNsense %d runs with the imported configuration", opn.VMID)
	return nil
}

func (a *app) opnsenseCommand() *cobra.Command {
	cmd := a.simple("opnsense", "Deploy the OPNsense firewall VM with config/opnsense-config.xml", a.runOPNsense)
	cmd.Flags().StringVar(&a.opnsenseImage, "image-url", "", "Nano image (.img.bz2) instead of the latest release")
	cmd.Flags().BoolVar(&a.opnsenseManualImport, "manual-import", false, "only create the VM; start it and import the config by hand")
	return cmd
}

// runOPNsenseEject removes the config ISO (root password hash, WebGUI key)
// once OPNsense has imported it: detaches the CD drive and deletes the file.
func (a *app) runOPNsenseEject(ctx context.Context) error {
	s, err := a.session(ctx)
	if err != nil {
		return err
	}
	opn := a.infra.OPNsense
	a.step("Removing the OPNsense config ISO")
	if g, err := s.api.FindGuest(ctx, opn.VMID); err != nil {
		return err
	} else if g != nil {
		var cfg map[string]any
		if err := s.api.Get(ctx, fmt.Sprintf("/nodes/%s/qemu/%d/config", s.node, opn.VMID), nil, &cfg); err != nil {
			return err
		}
		if ide2, _ := cfg["ide2"].(string); !strings.Contains(ide2, opnsenseISO) {
			a.info("VM %d has no config ISO in its CD drive (left as is)", opn.VMID)
		} else if err := s.api.Put(ctx, fmt.Sprintf("/nodes/%s/qemu/%d/config", s.node, opn.VMID),
			map[string][]string{"ide2": {"none,media=cdrom"}}); err != nil {
			return fmt.Errorf("detach the config ISO: %w", err)
		} else {
			a.ok("CD drive of VM %d emptied", opn.VMID)
		}
	}
	volid := a.infra.Proxmox.FileStorage + ":iso/" + opnsenseISO
	isos, err := s.api.ListContent(ctx, s.node, a.infra.Proxmox.FileStorage, "iso")
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(isos, func(c pve.StorageContent) bool { return c.VolID == volid }) {
		a.info("%s does not exist (skipped)", volid)
		return nil
	}
	if err := s.api.DeleteVolume(ctx, s.node, volid); err != nil {
		return fmt.Errorf("delete %s: %w", volid, err)
	}
	a.ok("%s deleted", volid)
	return nil
}
