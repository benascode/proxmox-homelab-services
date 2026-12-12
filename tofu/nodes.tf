################################################################################
# Fail at plan time when the target node (run input pve_node, else the only
# node of the host) does not exist, instead of timing out on every create.
################################################################################

data "proxmox_virtual_environment_nodes" "all" {}

resource "terraform_data" "target_node" {
  input = local.target_node

  lifecycle {
    precondition {
      condition     = local.target_node != "" && contains(local.host_nodes, local.target_node)
      error_message = length(local.host_nodes) == 0 ? "The API token sees no node - check PM_API_URL and the token's permissions." : local.target_node == "" ? "The host has several nodes (${join(", ", local.host_nodes)}) - pass one as run input pve_node (GitLab: PVE_NODE)." : "Node \"${local.target_node}\" is not a node of the host (nodes: ${join(", ", local.host_nodes)}) - check the run input pve_node (GitLab: PVE_NODE)."
    }
    # No DHCP in the lab: every guest and the runner need a static IPv4
    # address with prefix length (cidrnetmask accepts IPv4 only).
    precondition {
      condition     = alltrue([for a in local.static_addresses : can(cidrnetmask(a))])
      error_message = "Only static IPv4 addresses with prefix length are allowed (no DHCP): ${join(", ", [for a in local.static_addresses : a if !can(cidrnetmask(a))])}"
    }
  }
}
