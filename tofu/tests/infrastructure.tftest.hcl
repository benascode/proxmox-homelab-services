# Unit tests for the YAML -> resource mapping and the generated Ansible
# inventory. The providers are mocked, nothing is contacted.

mock_provider "proxmox" {
  mock_data "proxmox_virtual_environment_nodes" {
    defaults = {
      names = ["pve-test"]
    }
  }
}
mock_provider "local" {}

variables {
  pm_api_url           = "https://pve.example.invalid:8006/api2/json"
  pm_api_token_id      = "test@pve!test"
  pm_api_token_secret  = "not-a-secret"
  lxc_root_password    = "not-a-secret-123" # gitleaks:allow (test dummy)
  state_passphrase     = "not-a-secret-passphrase"
  ansible_ssh_key_file = "tests/fixtures/test_key"
  infrastructure_file  = "tests/fixtures/infrastructure.yml"
}

run "maps_yaml_to_resources" {
  command = plan

  assert {
    condition     = length(proxmox_virtual_environment_container.ct) == 2
    error_message = "every entry under containers must become one LXC"
  }

  assert {
    condition     = proxmox_virtual_environment_container.ct["webserver_01"].vm_id == 201
    error_message = "vmid not taken from YAML"
  }

  assert {
    condition     = proxmox_virtual_environment_container.ct["mimir_01"].initialization[0].dns[0].servers == tolist(["1.1.1.1"])
    error_message = "dns not taken from YAML"
  }

  assert {
    condition     = proxmox_virtual_environment_container.ct["webserver_01"].initialization[0].dns[0].servers == tolist(["10.10.20.1"])
    error_message = "without dns the gateway must be the resolver"
  }

  assert {
    condition     = proxmox_virtual_environment_container.ct["webserver_01"].initialization[0].dns[0].domain == "home.arpa"
    error_message = "search domain must default to home.arpa"
  }

  assert {
    condition     = proxmox_virtual_environment_container.ct["mimir_01"].memory[0].dedicated == 2048
    error_message = "memory not taken from YAML"
  }

  assert {
    condition     = proxmox_virtual_environment_container.ct["mimir_01"].disk[0].size == 16
    error_message = "container disk_size not taken from YAML"
  }

  assert {
    condition     = proxmox_virtual_environment_container.ct["webserver_01"].disk[0].size == 8
    error_message = "container disk must default to 8 GB"
  }

  assert {
    condition     = proxmox_virtual_environment_container.ct["webserver_01"].network_interface[0].bridge == "vmbr2"
    error_message = "bridge not taken from YAML"
  }

  assert {
    condition     = contains(proxmox_virtual_environment_container.ct["mimir_01"].tags, "mimir")
    error_message = "groups must become Proxmox tags"
  }

  assert {
    condition     = proxmox_virtual_environment_vm.vm["client_01"].disk[0].size == 10
    error_message = "VM disk size must default to 10 GB when disk_size is missing"
  }

  assert {
    condition     = proxmox_virtual_environment_vm.vm["client_01"].clone[0].vm_id == 9000
    error_message = "VM must be cloned from target_template"
  }

  assert {
    condition     = proxmox_virtual_environment_vm.vm["client_01"].initialization[0].user_account[0].username == "debian"
    error_message = "VM must get the cloud-init user for Ansible"
  }
}

run "restricts_ssh_key_to_runner" {
  command = plan

  assert {
    condition     = startswith(local.ansible_pub_key_restricted, "from=\"10.10.10.11,10.10.20.11\" ssh-ed25519 ")
    error_message = "SSH key must be restricted to the runner addresses from the declaration"
  }
}

run "generates_inventory" {
  command = plan

  assert {
    condition     = local.inventory.all.hosts["mimir-lxc"].ansible_host == "10.10.10.101"
    error_message = "container address missing"
  }

  assert {
    condition     = local.inventory.all.hosts["debian-vm"].ansible_user == "debian" && local.inventory.all.hosts["debian-vm"].ansible_become
    error_message = "VM must connect as the cloud-init user with become"
  }

  assert {
    condition     = keys(local.inventory.all.children.webservers.hosts) == ["nginx-lxc"]
    error_message = "groups must list their hosts"
  }

  assert {
    condition     = local.inventory.all.vars.ansible_ssh_private_key_file == "tests/fixtures/test_key"
    error_message = "inventory must point to the runner key"
  }

  assert {
    condition     = tolist(local.inventory.all.hosts["nginx-lxc"].dns_names) == tolist(["www"]) && length(local.inventory.all.hosts["debian-vm"].dns_names) == 0 && local.inventory.all.vars.dns_domain == "home.arpa"
    error_message = "inventory must carry dns_names and dns_domain"
  }

  assert {
    condition = (local.inventory.all.vars.lab_opnsense_lan_address == "10.10.10.1" &&
      local.inventory.all.vars.lab_lan_network == "10.10.10.0/24" &&
      local.inventory.all.vars.lab_dmz_network == "10.10.20.0/24" &&
    local.inventory.all.vars.lab_vpn_network == "10.10.30.0/24")
    error_message = "inventory must carry the lab networks of the declaration"
  }
}

run "rejects_invalid_api_url" {
  command = plan

  variables {
    pm_api_url = "http://pve:8006"
  }

  expect_failures = [var.pm_api_url]
}

run "rejects_unknown_target_node" {
  command = plan

  variables {
    pve_node = "missing-node"
  }

  expect_failures = [terraform_data.target_node]
}

run "pve_node_overrides_declaration" {
  command = plan

  variables {
    pve_node = "pve-override"
  }

  override_data {
    target = data.proxmox_virtual_environment_nodes.all
    values = {
      names = ["pve-override"]
    }
  }

  assert {
    condition     = proxmox_virtual_environment_container.ct["webserver_01"].node_name == "pve-override"
    error_message = "the run input pve_node must be used"
  }
}

run "rejects_invalid_pve_node" {
  command = plan

  variables {
    pve_node = "bad node;"
  }

  expect_failures = [var.pve_node]
}

run "uses_the_only_node_of_the_host" {
  command = plan

  assert {
    condition     = proxmox_virtual_environment_vm.vm[keys(proxmox_virtual_environment_vm.vm)[0]].node_name == "pve-test"
    error_message = "without pve_node the only node of the host must be used"
  }
}

run "requires_pve_node_on_several_nodes" {
  command = plan

  override_data {
    target = data.proxmox_virtual_environment_nodes.all
    values = {
      names = ["pve-a", "pve-b"]
    }
  }

  expect_failures = [terraform_data.target_node]
}

run "rejects_dhcp_address" {
  command = plan

  variables {
    infrastructure_file = "tests/fixtures/infrastructure-dhcp.yml"
  }

  expect_failures = [terraform_data.target_node]
}
