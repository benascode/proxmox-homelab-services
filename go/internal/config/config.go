// Package config loads config/infrastructure.yml, the single source of
// truth for the lab, and keeps host-dependent values in sync with it.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"

	"go.yaml.in/yaml/v3"
)

// DefaultPath is the declaration file relative to the repository root.
const DefaultPath = "config/infrastructure.yml"

// Infrastructure mirrors config/infrastructure.yml.
type Infrastructure struct {
	Proxmox         Proxmox              `yaml:"proxmox"`
	Network         Network              `yaml:"network"`
	Templates       Templates            `yaml:"templates"`
	OPNsense        OPNsense             `yaml:"opnsense"`
	Runner          Runner               `yaml:"runner"`
	Backup          Backup               `yaml:"backup"`
	Containers      map[string]Container `yaml:"containers"`
	VirtualMachines map[string]VM        `yaml:"virtual_machines"`

	builtin []byte // content of the built-in declaration, nil for files
	path    string
}

// Proxmox holds the host connection and storage settings.
type Proxmox struct {
	Host        string `yaml:"host"`
	LXCStorage  string `yaml:"lxc_storage"`
	VMStorage   string `yaml:"vm_storage"`
	FileStorage string `yaml:"file_storage"`
}

// Network lists the Linux bridges created on the host.
type Network struct {
	Domain  string   `yaml:"domain"` // internal DNS domain (Unbound on OPNsense)
	Bridges []Bridge `yaml:"bridges"`
}

// Bridge is one Linux bridge; an empty Address means a pure layer-2 bridge,
// empty Ports a bridge without physical uplink.
type Bridge struct {
	Name    string `yaml:"name"`
	Address string `yaml:"address"`
	Gateway string `yaml:"gateway"`
	Ports   string `yaml:"ports"`
	Comment string `yaml:"comment"`
}

// Templates names the VM template and the LXC template family.
type Templates struct {
	VMName     string `yaml:"vm_name"`
	VMImageURL string `yaml:"vm_image_url"`
	LXCPrefix  string `yaml:"lxc_prefix"`
}

// OPNsense describes the firewall VM.
type OPNsense struct {
	VMID     int    `yaml:"vmid"`
	Name     string `yaml:"name"`
	Config   string `yaml:"config"`
	Memory   int    `yaml:"memory"`
	Cores    int    `yaml:"cores"`
	DiskSize int    `yaml:"disk_size"`
	// LANAddress is the firewall's address in the LAN; DNSNames resolve to it.
	LANAddress string `yaml:"lan_address"`
	// DMZAddress is the firewall's address in the DMZ with prefix length;
	// DMZBridge the bridge of that network, WANBridge the host's uplink
	// bridge (default vmbr0).
	DMZAddress string    `yaml:"dmz_address"`
	DMZBridge  string    `yaml:"dmz_bridge"`
	WANBridge  string    `yaml:"wan_bridge"`
	DNSNames   []string  `yaml:"dns_names"`
	WireGuard  WireGuard `yaml:"wireguard"`
}

// WireGuard describes the VPN on OPNsense (values must match the server
// and peer in the OPNsense config).
type WireGuard struct {
	Network     string   `yaml:"network"`      // tunnel network; the firewall has its first address
	Port        int      `yaml:"port"`         // UDP port on the WAN address
	PeerAddress string   `yaml:"peer_address"` // tunnel address of the admin peer
	Routes      []string `yaml:"routes"`       // lab networks the peer routes through the tunnel
}

// Parsed returns the checked values: tunnel network, server and peer
// address and the routed networks.
func (w WireGuard) Parsed() (network netip.Prefix, server, peer netip.Addr, routes []netip.Prefix, err error) {
	network, err = netip.ParsePrefix(w.Network)
	if err != nil || !network.Addr().Is4() || network != network.Masked() || network.Bits() > 30 || network.Bits() < 16 {
		return network, server, peer, nil, fmt.Errorf("opnsense.wireguard.network: %q is not an IPv4 network from /16 to /30", w.Network)
	}
	server = network.Addr().Next()
	peer, err = netip.ParseAddr(w.PeerAddress)
	if err != nil || !network.Contains(peer) || peer == server || peer == network.Addr() {
		return network, server, peer, nil, fmt.Errorf("opnsense.wireguard.peer_address: %q is not a host address in %s other than %s", w.PeerAddress, network, server)
	}
	if w.Port < 1 || w.Port > 65535 {
		return network, server, peer, nil, fmt.Errorf("opnsense.wireguard.port: %d is not a port", w.Port)
	}
	if len(w.Routes) == 0 {
		return network, server, peer, nil, errors.New("opnsense.wireguard.routes must not be empty")
	}
	for _, r := range w.Routes {
		p, err := netip.ParsePrefix(r)
		if err != nil || !p.Addr().Is4() || p != p.Masked() || p.Bits() < 8 {
			return network, server, peer, nil, fmt.Errorf("opnsense.wireguard.routes: %q is not an IPv4 network of /8 or smaller (no default route: the peer only reaches the lab)", r)
		}
		if p.Overlaps(network) {
			return network, server, peer, nil, fmt.Errorf("opnsense.wireguard.routes: %q overlaps the tunnel network %s", r, network)
		}
		routes = append(routes, p)
	}
	return network, server, peer, routes, nil
}

// Runner describes the self-hosted CI runner container.
type Runner struct {
	VMID       int         `yaml:"vmid"`
	Hostname   string      `yaml:"hostname"`
	Memory     int         `yaml:"memory"`
	Cores      int         `yaml:"cores"`
	DiskSize   int         `yaml:"disk_size"`
	DNS        []string    `yaml:"dns"`
	DNSNames   []string    `yaml:"dns_names"`
	Interfaces []Interface `yaml:"interfaces"`
}

// Backup is the vzdump job of "pvelabctl pve backup-job": the guests whose
// data OpenTofu cannot recreate (state database, Vault).
type Backup struct {
	Storage    string `yaml:"storage"`
	Schedule   string `yaml:"schedule"`
	KeepDaily  int    `yaml:"keep_daily"`
	KeepWeekly int    `yaml:"keep_weekly"`
	VMIDs      []int  `yaml:"vmids"`
}

// Interface is one network interface of the runner container.
type Interface struct {
	Bridge    string `yaml:"bridge"`
	IPAddress string `yaml:"ip_address"`
	Gateway   string `yaml:"gw"`
}

// Container is one OpenTofu-managed LXC.
type Container struct {
	VMID      int      `yaml:"vmid"`
	Hostname  string   `yaml:"hostname"`
	Template  string   `yaml:"template"`
	IPAddress string   `yaml:"ip_address"`
	Groups    []string `yaml:"groups"`
	DNSNames  []string `yaml:"dns_names"` // extra names next to the hostname
	// Protection: Proxmox refuses to delete the container (data OpenTofu
	// cannot recreate); "Deploy → destroy" leaves it out.
	Protection bool `yaml:"protection"`
}

// VM is one OpenTofu-managed virtual machine.
type VM struct {
	VMID           int      `yaml:"vmid"`
	Hostname       string   `yaml:"hostname"`
	TargetTemplate int      `yaml:"target_template"`
	IPAddress      string   `yaml:"ip_address"`
	Groups         []string `yaml:"groups"`
	DNSNames       []string `yaml:"dns_names"` // extra names next to the hostname
}

// Load reads and validates the declaration file.
func Load(path string) (*Infrastructure, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parse(data, path)
}

func parse(data []byte, path string) (*Infrastructure, error) {
	var infra Infrastructure
	if err := yaml.Unmarshal(data, &infra); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	infra.path = path
	if err := infra.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &infra, nil
}

// Path returns the file the declaration was loaded from.
func (i *Infrastructure) Path() string { return i.path }

// Builtin reports whether the declaration is the copy built into the
// binary (changes stay in memory).
func (i *Infrastructure) Builtin() bool { return i.builtin != nil }

// OPNsenseConfigPath resolves the OPNsense config relative to the declaration.
func (i *Infrastructure) OPNsenseConfigPath() string {
	if filepath.IsAbs(i.OPNsense.Config) {
		return i.OPNsense.Config
	}
	return filepath.Join(filepath.Dir(i.path), i.OPNsense.Config)
}

func (i *Infrastructure) validate() error {
	var errs []error
	req := func(name, v string) {
		if v == "" {
			errs = append(errs, fmt.Errorf("%s is required", name))
		}
	}
	req("proxmox.vm_storage", i.Proxmox.VMStorage)
	req("proxmox.lxc_storage", i.Proxmox.LXCStorage)
	req("proxmox.file_storage", i.Proxmox.FileStorage)
	req("templates.vm_name", i.Templates.VMName)
	req("templates.vm_image_url", i.Templates.VMImageURL)
	req("templates.lxc_prefix", i.Templates.LXCPrefix)
	req("runner.hostname", i.Runner.Hostname)
	if i.OPNsense.VMID <= 0 || i.Runner.VMID <= 0 {
		errs = append(errs, errors.New("opnsense.vmid and runner.vmid must be positive"))
	}
	if len(i.Runner.Interfaces) == 0 {
		errs = append(errs, errors.New("runner.interfaces must not be empty"))
	}
	if b := i.Backup; b.Storage != "" {
		if b.Schedule == "" || len(b.VMIDs) == 0 {
			errs = append(errs, errors.New("backup needs schedule and vmids"))
		}
		if b.KeepDaily < 1 || b.KeepWeekly < 0 {
			errs = append(errs, errors.New("backup.keep_daily must be at least 1, keep_weekly not negative"))
		}
	}
	// Optional in the declaration; the commands that need it (wireguard,
	// pve harden) report it missing.
	if i.OPNsense.WireGuard.Network != "" {
		if _, _, _, _, err := i.OPNsense.WireGuard.Parsed(); err != nil {
			errs = append(errs, err)
		}
	}
	for _, b := range i.Network.Bridges {
		if b.Name == "" || b.Name == i.OPNsense.wanBridge() {
			errs = append(errs, fmt.Errorf("invalid bridge name %q (%s is the WAN bridge)", b.Name, i.OPNsense.wanBridge()))
		}
	}
	// Static IPv4 addresses only (no DHCP in the lab; OpenTofu sets ipv4).
	static := func(a string) bool {
		p, err := netip.ParsePrefix(a)
		return err == nil && p.Addr().Is4()
	}
	for k, ct := range i.Containers {
		if !static(ct.IPAddress) {
			errs = append(errs, fmt.Errorf("containers.%s.ip_address: %q is not a static IPv4 address with prefix length (the lab has no DHCP)", k, ct.IPAddress))
		}
	}
	for k, vm := range i.VirtualMachines {
		if !static(vm.IPAddress) {
			errs = append(errs, fmt.Errorf("virtual_machines.%s.ip_address: %q is not a static IPv4 address with prefix length (the lab has no DHCP)", k, vm.IPAddress))
		}
	}
	for _, nic := range i.Runner.Interfaces {
		if !static(nic.IPAddress) {
			errs = append(errs, fmt.Errorf("runner.interfaces: %q is not a static IPv4 address with prefix length (the lab has no DHCP)", nic.IPAddress))
		}
	}
	if i.OPNsense.LANAddress != "" || i.OPNsense.DMZAddress != "" {
		topo, err := i.Topology()
		if err != nil {
			errs = append(errs, err)
		} else if i.OPNsense.WireGuard.Network != "" {
			if wgNet, _, _, routes, err := i.OPNsense.WireGuard.Parsed(); err == nil {
				for name, n := range map[string]netip.Prefix{"LAN": topo.LAN.Masked(), "DMZ": topo.DMZ.Masked()} {
					if wgNet.Overlaps(n) {
						errs = append(errs, fmt.Errorf("opnsense.wireguard.network: %s overlaps the %s %s", wgNet, name, n))
					}
				}
				// The peer resolves through the firewall's LAN address.
				if !slices.ContainsFunc(routes, func(r netip.Prefix) bool { return r.Contains(topo.LAN.Addr()) }) {
					errs = append(errs, fmt.Errorf("opnsense.wireguard.routes must include the LAN address %s (the DNS server of the peer)", topo.LAN.Addr()))
				}
			}
		}
	}
	return errors.Join(errs...)
}
