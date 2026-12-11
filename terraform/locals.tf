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

  containers       = local.infra.containers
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
