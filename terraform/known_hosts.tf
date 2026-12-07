################################################################################
# SSH host keys of the guests (Ansible: StrictHostKeyChecking=accept-new)
################################################################################

locals {
  known_hosts_file = pathexpand("~/.ssh/known_hosts_pvelab")

  guest_addresses = merge(
    { for key, ct in proxmox_virtual_environment_container.ct : "ct-${key}" => { id = ct.id, address = split("/", local.containers[key].ip_address)[0] } },
    { for key, vm in proxmox_virtual_environment_vm.vm : "vm-${key}" => { id = vm.id, address = split("/", local.virtual_machines[key].ip_address)[0] } },
  )
}

# A new or recreated guest has a new host key: forget the old one, so
# Ansible learns the new key once instead of failing (or ignoring keys).
resource "terraform_data" "forget_host_key" {
  for_each = local.guest_addresses

  triggers_replace = [each.value.id, each.value.address]

  provisioner "local-exec" {
    # No file yet is fine; any other failure stops the apply.
    command = "[ ! -e \"$FILE\" ] || ssh-keygen -R \"$ADDRESS\" -f \"$FILE\" >/dev/null"
    environment = {
      ADDRESS = each.value.address
      FILE    = local.known_hosts_file
    }
  }
}
