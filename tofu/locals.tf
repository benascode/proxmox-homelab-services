################################################################################
# Locals derived from config/infrastructure.yml
################################################################################

locals {
  # Single source of truth, shared with pvelabctl.
  infra = yamldecode(file(coalesce(var.infrastructure_file, "${path.module}/../config/infrastructure.yml")))

  # The node is not declared (a reinstalled host may get another name):
  # the run input pve_node, else the only node of the host. Empty when
  # neither applies - nodes.tf then stops the plan.
  host_nodes = data.proxmox_virtual_environment_nodes.all.names
  target_node = (var.pve_node != null && var.pve_node != "" ? var.pve_node :
  length(local.host_nodes) == 1 ? local.host_nodes[0] : "")

  # Internal DNS domain (network.domain, default home.arpa).
  dns_domain = coalesce(try(local.infra.network.domain, null), "home.arpa")

  # Lab networks for Ansible (inventory vars): the LAN is the bridge whose
  # subnet holds the firewall's LAN address, the DMZ the network of its DMZ
  # address, the VPN the WireGuard network.
  opnsense_lan_address = local.infra.opnsense.lan_address
  lan_network = one([
    for b in local.infra.network.bridges :
    "${cidrhost(b.address, 0)}/${split("/", b.address)[1]}"
    if try(b.address, "") != "" && cidrcontains(try(b.address, "0.0.0.0/32"), local.opnsense_lan_address)
  ])
  dmz_network = "${cidrhost(local.infra.opnsense.dmz_address, 0)}/${split("/", local.infra.opnsense.dmz_address)[1]}"
  vpn_network = try(local.infra.opnsense.wireguard.network, "")

  containers = local.infra.containers
  static_addresses = concat(
    [for c in values(local.infra.containers) : try(c.ip_address, "")],
    [for v in values(local.infra.virtual_machines) : try(v.ip_address, "")],
    [for n in local.infra.runner.interfaces : try(n.ip_address, "")],
  )
  virtual_machines = local.infra.virtual_machines

  # Cloud-init user of the VMs (Debian cloud image default).
  vm_user = "debian"

  # The Ansible key is only accepted from the runner's LAN and DMZ
  # addresses.
  runner_addresses = [for nic in local.infra.runner.interfaces : split("/", nic.ip_address)[0]]
  ansible_pub_key_restricted = format("from=\"%s\" %s",
    join(",", local.runner_addresses),
  trimspace(file("${var.ansible_ssh_key_file}.pub")))
}
