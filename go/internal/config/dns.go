package config

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/benascode/proxmox-homelab-services/go/internal/opnsense"
)

// DefaultDomain is the internal DNS domain when network.domain is empty.
const DefaultDomain = "home.arpa"

// Domain returns the internal DNS domain.
func (i *Infrastructure) Domain() string {
	if i.Network.Domain != "" {
		return i.Network.Domain
	}
	return DefaultDomain
}

// HostRecords lists the internal DNS names of the lab: every guest's
// hostname and dns_names, the runner and the firewall, in the domain of
// the declaration. Names are unique; only a guest's own hostname gets the
// reverse (PTR) record.
func (i *Infrastructure) HostRecords() ([]opnsense.HostRecord, error) {
	for _, l := range strings.Split(i.Domain(), ".") {
		if !opnsense.ValidLabel(l) {
			return nil, fmt.Errorf("network.domain %q is not a valid DNS domain", i.Domain())
		}
	}
	var recs []opnsense.HostRecord
	seen := map[string]string{}
	add := func(owner, cidr, hostname string, extra []string) error {
		addr := cidr
		if p, err := netip.ParsePrefix(cidr); err == nil {
			addr = p.Addr().String()
		}
		if a, err := netip.ParseAddr(addr); err != nil || !a.Is4() {
			return fmt.Errorf("%s: invalid IPv4 address %q", owner, cidr)
		}
		names := extra
		if hostname != "" {
			names = append([]string{hostname}, extra...)
		}
		for n, name := range names {
			if !opnsense.ValidLabel(name) {
				return fmt.Errorf("%s: %q is not a valid DNS name (lower-case letters, digits, hyphens)", owner, name)
			}
			if other, dup := seen[name]; dup {
				return fmt.Errorf("%s: DNS name %q is already used by %s", owner, name, other)
			}
			seen[name] = owner
			recs = append(recs, opnsense.HostRecord{Hostname: name, Domain: i.Domain(), Address: addr, PTR: hostname != "" && n == 0})
		}
		return nil
	}
	if o := i.OPNsense; len(o.DNSNames) > 0 {
		if err := add("opnsense", o.LANAddress, "", o.DNSNames); err != nil {
			return nil, err
		}
	}
	if r := i.Runner; len(r.Interfaces) > 0 {
		if err := add("runner", r.Interfaces[0].IPAddress, r.Hostname, r.DNSNames); err != nil {
			return nil, err
		}
	}
	for _, k := range sortedKeys(i.Containers) {
		c := i.Containers[k]
		if err := add("containers."+k, c.IPAddress, c.Hostname, c.DNSNames); err != nil {
			return nil, err
		}
	}
	for _, k := range sortedKeys(i.VirtualMachines) {
		v := i.VirtualMachines[k]
		if err := add("virtual_machines."+k, v.IPAddress, v.Hostname, v.DNSNames); err != nil {
			return nil, err
		}
	}
	return recs, nil
}

func sortedKeys[T any](m map[string]T) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
