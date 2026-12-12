################################################################################
# Input variables. Secrets come from CI/CD as TF_VAR_*.
################################################################################

variable "pm_api_url" {
  type        = string
  description = "Proxmox API endpoint URL, e.g. https://host:8006/api2/json (CI secret PM_API_URL)"

  validation {
    condition     = can(regex("^https://[^/]+(:[0-9]+)?/api2/json/?$", var.pm_api_url))
    error_message = "pm_api_url must look like https://<host>:8006/api2/json."
  }
}

variable "pm_api_token_id" {
  type        = string
  description = "Proxmox API token ID, e.g. iac@pve!iac-token (CI secret PM_API_TOKEN_ID)"

  validation {
    condition     = can(regex("^[^@!]+@[^@!]+![^@!]+$", var.pm_api_token_id))
    error_message = "pm_api_token_id must have the form user@realm!tokenid."
  }
}

variable "pm_api_token_secret" {
  type        = string
  sensitive   = true
  description = "Proxmox API token secret (CI secret PM_API_TOKEN_SECRET)"
}

variable "lxc_root_password" {
  type        = string
  sensitive   = true
  description = "Console root password of every container; SSH accepts keys only (CI secret LXC_ROOT_PASSWORD)"

  validation {
    condition     = length(var.lxc_root_password) >= 12
    error_message = "lxc_root_password must be at least 12 characters long."
  }
}

variable "ansible_ssh_key_file" {
  type        = string
  description = "Private SSH key of the runner used by OpenTofu and Ansible; the public key is read from <path>.pub"
}

variable "pve_node" {
  type        = string
  default     = null
  description = "Proxmox node to create the guests on (GitHub run input pve_node, GitLab variable PVE_NODE); empty = the only node of the host"

  validation {
    condition     = var.pve_node == null || can(regex("^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)?$", var.pve_node))
    error_message = "pve_node must be a host name label (letters, digits, hyphens) or empty."
  }
}

variable "infrastructure_file" {
  type        = string
  default     = null
  description = "Path to the infrastructure declaration (default: config/infrastructure.yml)"
}

variable "state_passphrase" {
  type        = string
  sensitive   = true
  description = "Passphrase for the client-side state and plan encryption (CI secret STATE_PASSPHRASE); losing it means losing the state"

  validation {
    condition     = length(var.state_passphrase) >= 16
    error_message = "state_passphrase must be at least 16 characters long."
  }
}

variable "pm_api_insecure" {
  type        = bool
  default     = false
  description = "Skip TLS verification of the Proxmox API (only without the Proxmox root CA in the runner trust store)"
}
