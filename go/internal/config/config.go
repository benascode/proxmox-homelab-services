// Package config loads config/infrastructure.yml, the single source of
// truth for the lab, and keeps host-dependent values in sync with it.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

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
	LANAddress string   `yaml:"lan_address"`
	DNSNames   []string `yaml:"dns_names"`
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
	for _, b := range i.Network.Bridges {
		if b.Name == "" || b.Name == "vmbr0" {
			errs = append(errs, fmt.Errorf("invalid bridge name %q (vmbr0 is the WAN bridge)", b.Name))
		}
	}
	return errors.Join(errs...)
}
