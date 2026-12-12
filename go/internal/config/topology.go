package config

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
)

// DefaultWANBridge is the host's uplink bridge of a standard installation.
const DefaultWANBridge = "vmbr0"

func (o OPNsense) wanBridge() string {
	if o.WANBridge != "" {
		return o.WANBridge
	}
	return DefaultWANBridge
}

// Topology is the network of the lab derived from the declaration: the
// single source for the OPNsense config, the host and the inventory.
type Topology struct {
	Hostname, Domain string // firewall name (first dns_names entry) and DNS domain
	WANBridge        string
	LANBridge        string
	DMZBridge        string
	LAN              netip.Prefix // firewall address in the LAN with prefix length
	DMZ              netip.Prefix // firewall address in the DMZ with prefix length
	HostLAN          netip.Prefix // Proxmox host address in the LAN
	// Guests the firewall rules name (Ansible groups clients, alloy_gateway,
	// webservers; the runner's LAN interface).
	Desktop, Runner, Gateway, Web netip.Addr
}

// Topology derives the lab network; errors name the declaration keys.
func (i *Infrastructure) Topology() (*Topology, error) {
	o := i.OPNsense
	t := &Topology{Hostname: "opnsense", Domain: i.Network.Domain, WANBridge: o.wanBridge(), DMZBridge: o.DMZBridge}
	if len(o.DNSNames) > 0 {
		t.Hostname = o.DNSNames[0]
	}
	if t.Domain == "" {
		t.Domain = DefaultDomain
	}
	lan, err := netip.ParseAddr(o.LANAddress)
	if err != nil || !lan.Is4() {
		return nil, fmt.Errorf("opnsense.lan_address: %q is not an IPv4 address", o.LANAddress)
	}
	for _, b := range i.Network.Bridges {
		pr, err := netip.ParsePrefix(b.Address)
		if err == nil && pr.Masked().Contains(lan) {
			t.LANBridge, t.HostLAN, t.LAN = b.Name, pr, netip.PrefixFrom(lan, pr.Bits())
		}
	}
	if t.LANBridge == "" {
		return nil, fmt.Errorf("no bridge in network.bridges has an address in the network of opnsense.lan_address %s", lan)
	}
	if t.HostLAN.Addr() == lan {
		return nil, fmt.Errorf("the host and opnsense.lan_address share %s", lan)
	}
	t.DMZ, err = netip.ParsePrefix(o.DMZAddress)
	if err != nil || !t.DMZ.Addr().Is4() || t.DMZ.Bits() > 30 {
		return nil, fmt.Errorf("opnsense.dmz_address: %q is not an IPv4 address with prefix length (e.g. 10.10.20.1/24)", o.DMZAddress)
	}
	if t.DMZ.Masked().Overlaps(t.LAN.Masked()) {
		return nil, errors.New("opnsense.dmz_address overlaps the LAN")
	}
	if !slices.ContainsFunc(i.Network.Bridges, func(b Bridge) bool { return b.Name == t.DMZBridge }) || t.DMZBridge == t.LANBridge {
		return nil, fmt.Errorf("opnsense.dmz_bridge: %q is not a declared bridge other than the LAN bridge %s", t.DMZBridge, t.LANBridge)
	}
	for _, nic := range i.Runner.Interfaces {
		if pr, err := netip.ParsePrefix(nic.IPAddress); err == nil && nic.Bridge == t.LANBridge {
			t.Runner = pr.Addr()
		}
	}
	if !t.Runner.IsValid() {
		return nil, fmt.Errorf("runner.interfaces: no address on the LAN bridge %s", t.LANBridge)
	}
	for _, g := range []struct {
		group string
		dst   *netip.Addr
	}{{"clients", &t.Desktop}, {"alloy_gateway", &t.Gateway}, {"webservers", &t.Web}} {
		pr, err := i.GuestAddressInGroup(g.group)
		if err != nil {
			return nil, err
		}
		*g.dst = pr.Addr()
	}
	return t, nil
}

// GuestAddressInGroup returns the declared address (with prefix length)
// of the first guest (by key) in the Ansible group.
func (i *Infrastructure) GuestAddressInGroup(group string) (netip.Prefix, error) {
	type hit struct{ key, addr string }
	var found []hit
	for k, ct := range i.Containers {
		if slices.Contains(ct.Groups, group) {
			found = append(found, hit{k, ct.IPAddress})
		}
	}
	for k, vm := range i.VirtualMachines {
		if slices.Contains(vm.Groups, group) {
			found = append(found, hit{k, vm.IPAddress})
		}
	}
	if len(found) == 0 {
		return netip.Prefix{}, fmt.Errorf("no guest in group %s", group)
	}
	sort.Slice(found, func(a, b int) bool { return found[a].key < found[b].key })
	pr, err := netip.ParsePrefix(found[0].addr)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%s: ip_address %q: %w", found[0].key, found[0].addr, err)
	}
	return pr, nil
}
