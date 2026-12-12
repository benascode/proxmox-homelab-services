################################################################################
# Outputs
################################################################################

output "containers" {
  description = "Created containers: hostname, VMID and address"
  value = {
    for key, ct in proxmox_virtual_environment_container.ct : key => {
      hostname = ct.initialization[0].hostname
      vmid     = ct.vm_id
      address  = split("/", local.containers[key].ip_address)[0]
    }
  }
}

output "virtual_machines" {
  description = "Created VMs: name, VMID and address"
  value = {
    for key, vm in proxmox_virtual_environment_vm.vm : key => {
      name    = vm.name
      vmid    = vm.vm_id
      address = split("/", local.virtual_machines[key].ip_address)[0]
    }
  }
}

output "ansible_inventory" {
  description = "Path of the generated Ansible inventory"
  value       = local_file.ansible_inventory.filename
}
