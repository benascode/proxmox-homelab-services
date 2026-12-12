################################################################################
# Virtual machines from the "virtual_machines" block of
# config/infrastructure.yml, linked clones of the cloud-init template
################################################################################

resource "proxmox_virtual_environment_vm" "vm" {
  for_each = local.virtual_machines

  # Fails the plan early when the node does not exist (nodes.tf).
  depends_on = [terraform_data.target_node]

  node_name   = local.target_node
  vm_id       = each.value.vmid
  name        = each.value.hostname
  description = "Managed by OpenTofu (${each.key})"
  tags        = sort(concat(["homelab", "tofu"], lookup(each.value, "groups", [])))

  # Long disk operations on slow storage otherwise end in HTTP 596.
  timeout_create = 1200
  timeout_clone  = 1200

  clone {
    vm_id   = each.value.target_template
    full    = false # linked clone: fast and space-saving
    retries = 5
  }

  # qemu-guest-agent is baked into the template (pvelabctl pve vm-template).
  agent {
    enabled = true
  }

  cpu {
    cores = each.value.cores
    type  = "host"
  }

  memory {
    dedicated = each.value.memory
  }

  initialization {
    datastore_id = local.infra.proxmox.vm_storage

    # Ansible connects as the cloud-init user with the runner key;
    # "ssh_keys" in the declaration adds operator keys (e.g. for the
    # WAN SSH port forward).
    user_account {
      username = local.vm_user
      keys     = concat([local.ansible_pub_key_restricted], lookup(each.value, "ssh_keys", []))
    }

    ip_config {
      ipv4 {
        address = each.value.ip_address
        gateway = each.value.gw
      }
    }
  }

  disk {
    datastore_id = local.infra.proxmox.vm_storage
    interface    = "scsi0"
    size         = lookup(each.value, "disk_size", 10)
    # Freed blocks go back to the thin pool (fstrim in the guest).
    discard = "on"
  }

  network_device {
    bridge = each.value.bridge
  }

  started = true
  on_boot = true
}
