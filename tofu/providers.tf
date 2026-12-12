################################################################################
# Provider configuration
################################################################################

provider "proxmox" {
  endpoint  = var.pm_api_url
  api_token = "${var.pm_api_token_id}=${var.pm_api_token_secret}"
  # The runner trusts the Proxmox root CA ("pvelabctl pve runner-ca"), so
  # the API certificate is verified. Opt-out only for a first test.
  insecure = var.pm_api_insecure
}
