################################################################################
# LXC containers from the "containers" block of config/infrastructure.yml
################################################################################

resource "proxmox_virtual_environment_container" "ct" {
  for_each = local.containers

  # Fails the plan early when the node does not exist (nodes.tf).
  depends_on = [terraform_data.target_node]

  node_name      = local.target_node
  vm_id          = each.value.vmid
  description    = "Managed by OpenTofu (${each.key})"
  tags           = sort(concat(["homelab", "tofu"], lookup(each.value, "groups", [])))
  unprivileged   = true
  start_on_boot  = true
  timeout_create = 600
  # Guests with data OpenTofu cannot recreate ("protection: true" in the
  # declaration): Proxmox refuses to delete them, also a replacement in a
  # plan. Remove the flag in the declaration first to rebuild one.
  protection = lookup(each.value, "protection", false)

  cpu {
    cores = each.value.cores
  }

  memory {
    dedicated = each.value.memory
    swap      = 512
  }

  features {
    nesting = true
  }

  initialization {
    hostname = each.value.hostname

    user_account {
      password = var.lxc_root_password
      keys     = [local.ansible_pub_key_restricted]
    }

    ip_config {
      ipv4 {
        address = each.value.ip_address
        gateway = each.value.gw
      }
    }

    # Resolver: the gateway (Unbound on OPNsense knows the lab names) unless
    # the declaration lists "dns"; search domain network.domain. A change
    # restarts the container once.
    dns {
      domain  = local.dns_domain
      servers = lookup(each.value, "dns", [each.value.gw])
    }
  }

  network_interface {
    name   = "eth0"
    bridge = each.value.bridge
  }

  operating_system {
    template_file_id = each.value.template
    type             = "debian"
  }

  disk {
    datastore_id = local.infra.proxmox.lxc_storage
    size         = lookup(each.value, "disk_size", 8)
  }

  # A newer template (pvelabctl pve lxc-template) applies to new containers
  # only: replacing an existing one would wipe its data (Vault, UniFi,
  # mailboxes). Rebuild a container on purpose with "tofu apply -replace".
  lifecycle {
    ignore_changes = [operating_system[0].template_file_id]
  }

  # Waits until SSH is reachable (Ansible runs right after) and restricts
  # root logins to SSH keys - the root password is for the console only.
  provisioner "remote-exec" {
    inline = [
      "printf 'PermitRootLogin prohibit-password\\n' > /etc/ssh/sshd_config.d/10-root-key-only.conf",
      "systemctl restart ssh"
    ]

    connection {
      type        = "ssh"
      user        = "root"
      private_key = file(var.ansible_ssh_key_file)
      host        = split("/", each.value.ip_address)[0]
      timeout     = "5m"
    }
  }
}
