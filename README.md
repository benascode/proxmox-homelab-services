<p align="center">
  <img src=".github/assets/banner.svg" alt="proxmox-homelab-services - a Proxmox VE homelab as code: OPNsense with WireGuard VPN, LAN and DMZ, Vault PKI, RADIUS, UniFi, mail and observability" width="100%">
</p>

<p align="center">
  <a href="https://github.com/benascode/proxmox-homelab-services/actions/workflows/ci.yml"><img src="https://github.com/benascode/proxmox-homelab-services/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://github.com/benascode/proxmox-homelab-services/releases/latest"><img src="https://img.shields.io/github/v/release/benascode/proxmox-homelab-services?sort=semver" alt="Latest release"></a>
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/go-1.27.5-00ADD8?logo=go&logoColor=white" alt="Go 1.27.5"></a>
  <a href="https://opentofu.org/"><img src="https://img.shields.io/badge/opentofu-1.13.11-FFDA18?logo=opentofu&logoColor=black" alt="OpenTofu 1.13.11"></a>
  <a href="https://docs.ansible.com/ansible-core/"><img src="https://img.shields.io/badge/ansible--core-2.22.1-1A1A1A?logo=ansible&logoColor=white" alt="ansible-core 2.22.1"></a>
</p>

<p align="center">
  <a href="https://www.proxmox.com/en/products/proxmox-virtual-environment/overview"><img src="https://img.shields.io/badge/proxmox%20VE-9.3%2B-E57000?logo=proxmox&logoColor=white" alt="Proxmox VE 9.3+"></a>
  <a href="https://www.debian.org/"><img src="https://img.shields.io/badge/debian-13-A81D33?logo=debian&logoColor=white" alt="Debian 13"></a>
  <a href="https://opnsense.org/"><img src="https://img.shields.io/badge/opnsense-firewall-D94F00?logo=opnsense&logoColor=white" alt="OPNsense"></a>
  <a href="https://www.wireguard.com/"><img src="https://img.shields.io/badge/wireguard-VPN-88171A?logo=wireguard&logoColor=white" alt="WireGuard VPN"></a>
  <a href="https://developer.hashicorp.com/vault"><img src="https://img.shields.io/badge/vault-2.2.2-FFEC6E?logo=vault&logoColor=black" alt="Vault 2.2.2"></a>
  <a href="https://www.postgresql.org/"><img src="https://img.shields.io/badge/postgresql-19-4169E1?logo=postgresql&logoColor=white" alt="PostgreSQL 19"></a>
  <a href="https://opentelemetry.io/"><img src="https://img.shields.io/badge/opentelemetry-OTLP-425CC7?logo=opentelemetry&logoColor=white" alt="OpenTelemetry"></a>
  <a href="https://grafana.com/oss/grafana/"><img src="https://img.shields.io/badge/grafana-13.4.0-F46800?logo=grafana&logoColor=white" alt="Grafana 13.4.0"></a>
  <a href="https://grafana.com/oss/mimir/"><img src="https://img.shields.io/badge/mimir-3.2.7-F46800?logo=grafana&logoColor=white" alt="Mimir 3.2.7"></a>
  <a href="https://grafana.com/oss/loki/"><img src="https://img.shields.io/badge/loki-3.7.11-F46800?logo=grafana&logoColor=white" alt="Loki 3.7.11"></a>
  <a href="https://grafana.com/oss/alloy-opentelemetry-collector/"><img src="https://img.shields.io/badge/alloy-1.22.1-F46800?logo=grafana&logoColor=white" alt="Alloy 1.22.1"></a>
  <a href="https://kubernetes.io/"><img src="https://img.shields.io/badge/kubernetes-1.37.4-326CE5?logo=kubernetes&logoColor=white" alt="Kubernetes 1.37.4"></a>
  <a href="https://docs.docker.com/engine/swarm/"><img src="https://img.shields.io/badge/docker-swarm-2496ED?logo=docker&logoColor=white" alt="Docker Swarm"></a>
  <a href="https://www.freeradius.org/"><img src="https://img.shields.io/badge/freeradius-3.2.11-1F5F99" alt="FreeRADIUS 3.2.11"></a>
  <a href="https://www.postfix.org/"><img src="https://img.shields.io/badge/postfix-%2B%20dovecot%202.4.5-4B4B4B" alt="Postfix and Dovecot 2.4.5"></a>
  <a href="https://ui.com/"><img src="https://img.shields.io/badge/unifi-10.6.109-0559C9?logo=ubiquiti&logoColor=white" alt="UniFi 10.6.109"></a>
  <a href="https://github.com/features/actions"><img src="https://img.shields.io/badge/github%20actions-CI%2FCD-2088FF?logo=githubactions&logoColor=white" alt="GitHub Actions"></a>
  <a href="https://docs.gitlab.com/ci/"><img src="https://img.shields.io/badge/gitlab%20ci-fallback-FC6D26?logo=gitlab&logoColor=white" alt="GitLab CI"></a>
</p>

# proxmox-homelab-services

A Proxmox VE homelab as code: a single Proxmox VE host
becomes a small data centre with an OPNsense firewall (WAN/LAN/DMZ), a
Debian client VM and an OpenTelemetry-based observability stack (Alloy,
Mimir, Loki, Grafana) behind it. The Go CLI `pvelabctl` prepares the host
once; OpenTofu and Ansible build and configure everything else from
GitHub Actions (or GitLab CI) via a self-hosted runner in the lab.

Everything installation-specific (host, WAN addresses, passwords) comes
from environment secrets; the repository only holds examples (see
[Configuration](#configuration)).

## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Network plan](#network-plan)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Usage](#usage)
- [Operations](#operations)
- [Security](#security)
- [Design notes](#design-notes)
- [Limitations](#limitations)
- [Development](#development)
- [License](#license)

## Features

- **Host preparation with `pvelabctl`** (Go): IaC user + API token, LAN/DMZ
  bridges, Debian 13 cloud-init VM template, Debian 13 LXC template,
  OPNsense with its config imported automatically (serial console),
  self-hosted CI runner, host hardening, full teardown. Uses the Proxmox
  API, falls back to `pvesh` over SSH.
- **Closed by default**: from the internet only WireGuard (UDP 51820) and
  the nginx demo site (8443) are open. The Proxmox UI/SSH, the OPNsense
  GUI, RDP and every web interface are reached through the WireGuard VPN;
  an optional break-glass list (`ADMIN_ALLOWED_SOURCES`) opens Proxmox
  22/8006 for given networks. `pvelabctl pve harden` sets the Proxmox
  firewall (policy DROP), sshd, fail2ban, security updates and sysctl.
- **Single source of truth**: `config/infrastructure.yml` declares host,
  bridges, networks, domain, templates, runner and every VM/LXC;
  `pvelabctl` and OpenTofu read it, the OpenTofu inventory hands the
  networks to Ansible (`lan_network`, `dmz_network`, `vpn_network`,
  `opnsense_lan_address`, `dns_domain`), and the OPNsense config is
  rendered from it - no lab address is hard-coded elsewhere.
- **Infrastructure as code**: OpenTofu (bpg/proxmox) creates the guests
  and writes a YAML Ansible inventory with the groups from the declaration.
- **Configuration management**: Ansible roles for Mimir, Loki, the Alloy
  gateway, an Alloy agent on every guest, nginx (nginx.org mainline) and
  Grafana (datasources and dashboards provisioned); Mimir, Loki, Alloy,
  nginx and Grafana pinned and held.
- **HTTPS everywhere**: every web interface of the lab (Grafana, nginx,
  PostfixAdmin, Portainer, Headlamp, Mimir, Loki, Vault, UniFi and the
  OPNsense web GUI) serves a Vault certificate; plain HTTP is redirected
  or refused, and Firefox on debian-vm trusts the lab root CA.
- **Internal DNS**: Unbound on OPNsense resolves every guest as
  `<hostname>.home.arpa` plus service names such as `grafana.home.arpa`,
  `vault.home.arpa` or `mail.home.arpa` (`dns_names` in
  `config/infrastructure.yml`, synced through the API on every deploy);
  the names are in the certificates, and `grafana.home.arpa` in a
  browser, with `http://` or `https://`, redirects to the HTTPS port of
  the UI (the short name `grafana` works with `http://` only: it is not
  in the certificate).
- **Desktop client**: debian-vm gets XFCE, Firefox ESR and xrdp; RDP
  through the VPN gives a browser inside the LAN (besides the VPN peer the
  only client that may open the OPNsense GUI).
- **Docker Swarm with Portainer CE**: a manager and a worker LXC get Docker
  CE (official apt repository, pinned and held), form a swarm (incl. the
  LXC ingress IP forwarding fix) and run Portainer CE with an agent on
  every node (`config/portainer-agent-stack.yml`, images pinned by digest).
- **Kubernetes with kubeadm**: a control plane and a worker VM with
  containerd, Cilium as CNI and Headlamp as web UI (NodePort); Kubernetes
  packages, containerd, Helm and both charts pinned; log-in accounts
  `headlamp-viewer` (read-only) and `headlamp-admin`; the deploy option
  `rebuild_kubernetes` replaces the cluster with a fresh one.
- **Lab PKI with Vault**: a root and an intermediate CA in Vault (raft,
  single node, unseals itself); every guest trusts the root CA, and the
  roles request 90-day server certificates for `<host>.home.arpa`
  (OPNsense gets its own through the API); a
  weekly workflow renews them 30 days before expiry, and Grafana mails
  an alert if one gets within 21 days of expiry or a guest stops
  reporting it; blackbox probes check every web interface (also OPNsense)
  and mail port and alert on failures and on served certificates below
  14 days.
- **Network services**: FreeRADIUS (WPA-Enterprise via PEAP/TTLS with a
  Vault certificate), the UniFi Network Application with MongoDB (also
  with a Vault certificate), and a
  mail server in the DMZ (Postfix + Dovecot with domains, mailboxes and
  aliases in PostgreSQL 19, managed in PostfixAdmin 4 on PHP 8.6 and
  nginx; optional smarthost).
- **Proxmox metrics via OpenTelemetry**: the Proxmox VE 9.3 OpenTelemetry
  metric server pushes OTLP over HTTPS (certificate checked) to the Alloy
  gateway, which forwards to Mimir; every deploy checks that the series
  arrive, and Grafana alerts when they stop.
- **Two CI systems, one toolchain**: GitHub Actions (lead) and GitLab CI
  (fallback) run the same `pvelabctl`, tool versions and variable names.
- **Release archives**: tagging `vX.Y.Z` builds `pvelabctl` for Linux,
  macOS and Windows (amd64, arm64) as `.tar.gz` / `.zip`.
- **Backups**: a vzdump job (`pvelabctl pve backup-job`) for the guests
  OpenTofu cannot recreate or that hold history - the runner with the
  state database and its daily dumps, Vault with a daily Raft snapshot,
  Mimir and Loki; these four are also protected against deletion.
- **Self-hosted state**: OpenTofu keeps the state in PostgreSQL 19 on the
  runner container (Unix socket, peer authentication, advisory locks),
  encrypted client-side with AES-GCM (`STATE_PASSPHRASE`); daily
  `pg_dump`. No cloud account needed.

## How it works

```mermaid
flowchart LR
  M[pvelabctl<br/>local, once] -->|API / SSH| P[(Proxmox VE)]
  M -->|creates| R[CI runner LXC<br/>10.10.10.11]
  G[GitHub Actions / GitLab CI] -->|job| R
  R -->|OpenTofu| P
  R <-->|state, encrypted| S[(PostgreSQL on the runner)]
  R -->|Ansible| C[LXC + VM]
  P -->|OTLP metrics, HTTPS| GW[Alloy gateway<br/>10.10.10.151]
  C -->|logs + host metrics<br/>Alloy agents| GW
  GW --> MI[(Mimir)]
  GW --> LO[(Loki)]
  MI --> GR[Grafana]
  LO --> GR
```

1. `pvelabctl pve ...` (run locally) prepares the host: IaC API user,
   bridges `vmbr1`/`vmbr2`, templates, OPNsense and the CI runner; after
   the first deploy `pvelabctl pve harden` closes the host.
2. A deploy run on the runner executes `tofu apply`: one LXC/VM per
   entry in `config/infrastructure.yml`, the Ansible SSH key restricted to
   the runner's addresses, inventory `ansible/inventory/hosts.yml`.
3. Ansible sets up Vault (lab PKI) first and replaces the OPNsense web
   GUI certificate through the API, then the network services and mail
   (PostfixAdmin), Mimir and Loki, the Alloy gateway, nginx, Docker Swarm
   with Portainer, Kubernetes with Headlamp, the desktop, the Alloy agents
   on all other guests and finally Grafana - every web interface with a
   Vault certificate.
4. `pvelabctl metrics register` registers the gateway as Proxmox
   OpenTelemetry metric server (`otel-gateway`, OTLP over HTTPS on port
   4318, certificate checked), `metrics check` waits for the Proxmox
   series in Mimir, and `ci host-check` warns if the host firewall differs
   from the hardening (read-only).

Telemetry flow:

| Source | Protocol | Gateway port | Backend |
|---|---|---|---|
| Proxmox VE (node, guests, storage) | OTLP/HTTPS (JSON, gzip) | 4318 | Mimir (`/otlp`) |
| Alloy agents: journal + `/var/log` | Loki push over HTTPS | 3100 | Loki |
| Alloy agents: host metrics (node exporter) | Prometheus remote write over HTTPS | 9090 | Mimir |
| Gateway itself, blackbox probes | – | – | Loki / Mimir |

All receivers use the gateway's lab certificate (`alloy.home.arpa`);
OTLP/gRPC (4317) is TLS as well.

## Network plan

| Bridge | Network | Role | Gateway |
|---|---|---|---|
| `vmbr0` | `203.0.113.0/24` | WAN | `203.0.113.1` |
| `vmbr1` | `10.10.10.0/24` | LAN (host `10.10.10.10`) | `10.10.10.1` (OPNsense) |
| `vmbr2` | `10.10.20.0/24` | DMZ | `10.10.20.1` (OPNsense) |
| – (WireGuard on OPNsense) | `10.10.30.0/24` | VPN (admin peer `10.10.30.2`) | `10.10.30.1` |

| VM / CT | VMID | Address | Network | Type | Created by |
|---|---|---|---|---|---|
| opnsense-firewall | 999 | WAN `203.0.113.10`, LAN `10.10.10.1`, DMZ `10.10.20.1` | vmbr0/1/2 | VM | `pvelabctl pve opnsense` |
| runner-ansible-lxc | 10011 | `10.10.10.11/24`, `10.10.20.11/24` | vmbr1/2 | LXC (protected) | `pvelabctl pve runner` |
| debian-vm | 10100 | `10.10.10.100/24` | LAN | VM (cloud-init), XFCE desktop via RDP | OpenTofu + Ansible |
| grafana-lxc | 10150 | `10.10.10.150/24` | LAN | LXC | OpenTofu |
| alloy-gw-lxc | 10151 | `10.10.10.151/24` | LAN | LXC | OpenTofu |
| mimir-lxc | 10152 | `10.10.10.152/24` | LAN | LXC (protected) | OpenTofu |
| loki-lxc | 10153 | `10.10.10.153/24` | LAN | LXC (protected) | OpenTofu |
| nginx-lxc | 20100 | `10.10.20.100/24` | DMZ | LXC | OpenTofu |
| swarm-manager-01 | 10118 | `10.10.10.118/24` (DNS 1.1.1.1) | LAN | LXC, Docker Swarm manager + Portainer CE | OpenTofu + Ansible |
| swarm-worker-01 | 10119 | `10.10.10.119/24` (DNS 1.1.1.1) | LAN | LXC, Docker Swarm worker | OpenTofu + Ansible |
| k8s-master-01 | 10120 | `10.10.10.120/24` | LAN | VM, Kubernetes control plane + Headlamp (NodePort 30080) | OpenTofu + Ansible |
| k8s-worker-01 | 10121 | `10.10.10.121/24` | LAN | VM, Kubernetes worker | OpenTofu + Ansible |
| vault-lxc | 10160 | `10.10.10.160/24` | LAN | LXC (protected), Vault PKI (root + intermediate CA), HTTPS 8200 | OpenTofu + Ansible |
| radius-lxc | 10161 | `10.10.10.161/24` | LAN | LXC, FreeRADIUS (PEAP/TTLS) | OpenTofu + Ansible |
| unifi-lxc | 10162 | `10.10.10.162/24` | LAN | LXC, UniFi Network Application + MongoDB (Docker), HTTPS 8443 | OpenTofu + Ansible |
| mail-lxc | 20160 | `10.10.20.160/24` | DMZ | LXC, Postfix (submission 587) + Dovecot (IMAPS 993) + PostfixAdmin (HTTPS 443), PostgreSQL 19 | OpenTofu + Ansible |

Open from the internet (OPNsense WAN, `config/opnsense-config.xml`):

| WAN port | Target | Service |
|---|---|---|
| UDP 51820 | OPNsense | WireGuard VPN (admin access) |
| 8443 | `10.10.20.100:443` | nginx demo site (HTTPS) |

Access model:

| Target | Allowed from |
|---|---|
| Proxmox UI 8006, SSH 22 (host `10.10.10.10`) | VPN; the runner (API 8006 only); networks in `ADMIN_ALLOWED_SOURCES` (break-glass, on the public address) |
| OPNsense GUI/SSH | debian-vm `10.10.10.100` and the VPN peer (`opnsense.wireguard.peer_address`, on `https://10.10.10.1`) only (runner: API 443, gateway: certificate probe); blocked from the rest of the LAN, the DMZ and the VPN |
| RDP to debian-vm, every web interface, guest SSH | VPN (all lab networks) and LAN |

DMZ → LAN rules: agents → gateway (3100, 9090); everything else from the
DMZ to the LAN is blocked (and logged) before the rule "DMZ allow
Internet". The anti-lockout rule of OPNsense is off: the rules above
decide.

The client VM accepts only the runner's Ansible key; add operator keys
with `ssh_keys: ["ssh-ed25519 ..."]` under its entry in
`config/infrastructure.yml` to log in over the VPN.

## Requirements

| What | Details |
|---|---|
| Proxmox VE | 9.3 or newer (OpenTelemetry metric server) on a dedicated server, root access; CPU with AVX (MongoDB of UniFi) |
| Workstation | `pvelabctl` (release binary for Linux, macOS or Windows, or `go run`); network access to the host on 8006 (API) and/or 22 (SSH) - after `pve harden` through the VPN or from `ADMIN_ALLOWED_SOURCES`; a WireGuard client |
| GitHub | this repository, environment `production` with the secrets below |
| State | PostgreSQL 19 in the runner container, set up by `pvelabctl pve runner` / `pve state-db`; nothing external |
| Runner LXC | created by `pvelabctl pve runner` (Go preinstalled); jobs install their own toolchain |

## Quick start

Get `pvelabctl` from the latest release (*Releases*: `pvelabctl_<version>_<os>_<arch>.tar.gz`,
Windows `.zip`; check `SHA256SUMS`) or run it from the checkout with
`go -C go run ./cmd/pvelabctl` (Go 1.27). Install on macOS / Linux
(the archive keeps the executable bit; macOS needs the quarantine flag of
the unsigned binary removed once per download):

Set `ARCHIVE` to your download (`darwin_arm64` = Apple silicon,
`darwin_amd64`, `linux_amd64`, `linux_arm64`); on Linux use
`sha256sum -c -` instead of `shasum -a 256 -c -` and skip `xattr` (macOS
only). Every step runs only if the previous one succeeded:

```sh
cd ~/Downloads
ARCHIVE=$(ls pvelabctl_*_darwin_arm64.tar.gz)
grep " $ARCHIVE\$" SHA256SUMS | shasum -a 256 -c - &&
  tar -xzf "$ARCHIVE" pvelabctl &&
  { xattr -d com.apple.quarantine pvelabctl 2>/dev/null; true; } &&
  sudo install -o root -m 0755 pvelabctl /usr/local/bin/pvelabctl &&
  rm pvelabctl &&
  pvelabctl --help
```

On Windows extract the `.zip` and put `pvelabctl.exe` into a folder on
`PATH`; SmartScreen may ask once (*More info → Run anyway*).

**Tab completion** (commands, flags, `--transport` and `--ci` values) -
enable it once per shell, then open a new terminal (an already open zsh
also finds a newly installed `pvelabctl` only after `rehash`):

| Shell | Once |
|---|---|
| zsh (macOS default) | `echo 'autoload -Uz compinit && compinit' >> ~/.zshrc; echo 'source <(pvelabctl completion zsh)' >> ~/.zshrc` |
| bash (Linux, needs package `bash-completion`) | `echo 'source <(pvelabctl completion bash)' >> ~/.bashrc` |
| fish | `mkdir -p ~/.config/fish/completions && pvelabctl completion fish > ~/.config/fish/completions/pvelabctl.fish` |
| PowerShell (Windows) | `if (!(Test-Path $PROFILE)) { New-Item -Force -ItemType File $PROFILE }; Add-Content $PROFILE 'pvelabctl completion powershell \| Out-String \| Invoke-Expression'` |

Skip the `compinit` line if `~/.zshrc` already has one (e.g. Oh My Zsh);
the `source` line must come after it. Inside the repository it uses
`config/infrastructure.yml` and `config/opnsense-config.xml` (also from
subdirectories, or `--config`). Release binaries carry both files of their
tag, so `pvelabctl pve ...` also works from any directory; values that
`infra sync` would write back are then only shown - set them in the
repository. `tools install` always needs the checkout.

```bash
git clone git@github.com:benascode/proxmox-homelab-services.git
cd proxmox-homelab-services
export PVE_HOST=<host>   # address of the Proxmox host (never stored in the repository)
# WAN side, root password and API credentials of OPNsense (checked before
# setup changes anything); store the same API values as CI secrets
export OPNSENSE_WAN_ADDRESS=<address> OPNSENSE_WAN_PREFIX=<prefix> OPNSENSE_WAN_GATEWAY=<gateway>
read -rs OPNSENSE_ROOT_PASSWORD && export OPNSENSE_ROOT_PASSWORD
export OPNSENSE_API_KEY="$(openssl rand -base64 30)"
read -rs OPNSENSE_API_SECRET && export OPNSENSE_API_SECRET   # 32-72 characters
# WireGuard keys once into a local file (0600, never into GitHub), then load it
pvelabctl wireguard keys -o ~/.config/pvelab-secrets
set -a; . ~/.config/pvelab-secrets; set +a
pvelabctl pve ssh-key   # once: creates ~/.ssh/iac, authorizes it (root password)
pvelabctl pve setup     # user, bridges, LXC + VM template, OPNsense (config imported)
```

Run the commands inside the checkout, so values written back land in
`config/infrastructure.yml`.

**After a reinstall of the Proxmox host** `pvelabctl` refuses SSH with
"host key ... changed". Only then remove the old key and compare the new
fingerprint with the ones the host shows on its console
(`for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$f"; done`)
before confirming it:

```bash
ssh-keygen -R 203.0.113.5
pvelabctl pve ssh-key
```

1. `pve setup` asks to trust the API certificate and for the `root@pam`
   password, then prints `PM_API_URL` (the host's LAN address
   `https://10.10.10.10:8006/api2/json`, which the runner uses; the API
   certificate gets that address), `PM_API_TOKEN_ID` and
   `PM_API_TOKEN_SECRET` - store them as secrets (see below). A rerun keeps
   an existing token (CI stays valid); `pve user --rotate` replaces it. It also
   updates LXC template and VM template ID in `config/infrastructure.yml`;
   commit that change if it differs.
2. OPNsense (VM 999) is created, booted and its configuration imported
   through the serial console; `pvelabctl` waits until the boot banner
   shows the WAN, LAN and DMZ addresses of the configuration (also after
   the clean restart), restarts the VM cleanly and removes the config ISO (it
   holds the password hashes and keys). If that fails it prints the
   manual way (`qm terminal 999`, `opnsense-importer cd0`, then
   `pvelabctl pve opnsense-eject`); `pve opnsense --manual-import` skips
   the automation. The web GUI answers on `https://10.10.10.1` with a
   self-signed certificate until the first deploy replaces it with one
   from Vault.
3. `pvelabctl pve runner` creates the runner (default `github`; paste the
   token from *Settings → Actions → Runners → New self-hosted runner*).
4. State database: `pvelabctl pve runner` already installed PostgreSQL 19
   in the runner container (`pvelabctl pve state-db` repeats it for an
   existing runner, idempotent). Choose a long random `STATE_PASSPHRASE`
   and keep a copy outside GitHub (password manager): without it the
   state cannot be decrypted.
   The daily dumps (`/var/backups/tofu-state/tofu_state-<weekday>.dump`,
   the last seven days) live in the same container: set `backup.storage` in `config/infrastructure.yml` to a
   storage off this host (NFS/CIFS share or Proxmox Backup Server with
   content "backup") and run `pvelabctl pve backup-job`. Restore:
   `pg_restore -d tofu_state` as user `postgres`, then a `plan` with the
   same passphrase.
5. Check environment `production` (see [Configuration](#configuration)):
   `STATE_PASSPHRASE`, the three `PM_API_*` from step 1, `LXC_ROOT_PASSWORD`,
   `GRAFANA_ADMIN_PASSWORD`, `PORTAINER_ADMIN_PASSWORD`, `DESKTOP_PASSWORD`,
   `RADIUS_SECRET`, `RADIUS_USER_PASSWORD`, `UNIFI_MONGO_PASSWORD`,
   `UNIFI_MONGO_ROOT_PASSWORD`, `MAIL_PASSWORD`,
   `POSTFIXADMIN_ADMIN_PASSWORD`, `OPNSENSE_API_KEY`, `OPNSENSE_API_SECRET`
   (rules in [Required](#required-environment-production)).
6. In GitHub: *Actions → Deploy → Run workflow → `apply`*.
7. Close the host: `pvelabctl pve harden`, from the VPN (see
   [WireGuard](#wireguard-vpn)) or from an address in
   `ADMIN_ALLOWED_SOURCES` (export it locally with the same value as the
   secret). The first time, the host has no route back into the VPN yet:
   run it from an address in `ADMIN_ALLOWED_SOURCES`, or let it install
   only that route and run it again through the VPN. It refuses to lock
   out the current connection and arms a rollback before it touches the
   firewall (the firewall switches itself off after 3 minutes unless new
   SSH and web UI connections work). It also installs the lab root CA
   (compared with the one Vault serves) and registers the metric server:
   on the first deploy the host cannot check the gateway certificate yet,
   so *Register Proxmox metric server* and *Check the Proxmox metrics*
   only warn until then.
8. By hand on the host (not automated): a second factor (TOTP) for
   `root@pam` (*Datacenter → Permissions → Two Factor*), `apt full-upgrade`
   with a reboot when a new kernel is installed, a notification target
   (*Datacenter → Notifications*), and a look at
   `/root/.ssh/authorized_keys` for keys you do not know.

Every step is also a single command (`pvelabctl pve --help`):

| Command | Access |
|---|---|
| `pve ssh-key` | SSH (password once) |
| `pve user [--rotate]` | API |
| `pve bridges` | API |
| `pve vm-template` | API + SSH (`virt-customize`) |
| `pve lxc-template` | API (+ SSH `pveam update`) |
| `pve opnsense [--image-url] [--manual-import]` | API + SSH (image, config ISO, serial console for the import) |
| `pve runner [--ci github\|gitlab] [--url] [--ansible-key-file]` | API + SSH (`pct exec`); `--ansible-key-file` reuses an existing Ansible key (see [Operations](#operations)) |
| `pve state-db` | API + SSH (`pct exec`): PostgreSQL 19 for the state in the runner container |
| `pve opnsense-eject` | API: empty the CD drive, delete the config ISO |
| `pve runner-register [--url]` | API + SSH (`pct exec`): move the runner to another repository |
| `pve runner-ca` | API + SSH (`pct exec`): trust the Proxmox root CA in the runner |
| `pve backup-job` | API: vzdump job `pvelab` from `backup` in the declaration (runner, Vault) |
| `pve harden [--force]` | API + SSH: host firewall (DROP; VPN, runner, `ADMIN_ALLOWED_SOURCES`), sshd, fail2ban, security updates, sysctl, VPN route, lab root CA, API certificate with the LAN address |
| `pve teardown` | API |
| `infra sync` | API |
| `metrics register [--gateway]` | API token (CI): metric server `otel-gateway`, HTTPS with certificate check |
| `metrics check [--ca] [--wait] [--strict]` | Mimir from the runner: the Proxmox series arrive (fails if some are missing, warns if none arrive) |
| `ci mask-nodes` | API token (CI) |
| `ci host-check` | API token (CI), read-only: warnings when the host firewall differs from `pve harden` |
| `ci tofu-replace [--group]` | `-replace` arguments for the guests of a group (deploy option `rebuild_kubernetes`) |
| `wireguard keys [-o]`, `wireguard client-config [-o]` | – (local): VPN keys, wg-quick file of the admin peer |
| `tools install [--dev]` | – |
| `opnsense webgui-cert-check\|webgui-cert-install` | OPNsense API from the runner (role `opnsense_cert`): check the web GUI certificate, install one from Vault |
| `opnsense dns-sync [--check]` | OPNsense API from the runner (role `opnsense_dns`): Unbound host overrides = hostnames and `dns_names` of the declaration (own entries are marked; entries made by hand stay) |
| `guest vault init\|unseal\|snapshot\|issue\|token`, `guest cert check\|metrics`, `guest keystore check`, `guest wait-path`, `guest redirect` | on the guests (installed by Ansible, called by roles and systemd units) |

Global flags: `--transport auto|api|ssh` (default `auto`: API, falls back
to `pvesh` over SSH when the API is not usable), `--fingerprint` /
`PVE_FINGERPRINT` (API certificate pin), `--yes`, `--config`,
`--host` / `PVE_HOST`, `--node` / `PVE_NODE`.
Non-interactive use: `PVE_PASSWORD`, `PVE_SSH_PASSWORD`, `RUNNER_TOKEN`.

**Another Proxmox host**: `--host` overrides `proxmox.host`; the node is
taken from `--node` / `PVE_NODE` (Deploy: secret `PVE_NODE`), else the only node of the
host. Everything else (bridges, VMIDs, storage names `local`/`local-lvm`)
is the same lab. The WAN side of OPNsense (address, prefix, gateway) and
its root password come from the secrets `OPNSENSE_WAN_ADDRESS`,
`OPNSENSE_WAN_PREFIX`, `OPNSENSE_WAN_GATEWAY` and `OPNSENSE_ROOT_PASSWORD`;
`pvelabctl pve opnsense` fills them into `config/opnsense-config.xml`
together with the API key of the user `pvelab` (`OPNSENSE_API_KEY`, bcrypt
hash of `OPNSENSE_API_SECRET`), the WireGuard keys (`OPNSENSE_WG_*`) and an
initial self-signed web GUI certificate whose
key is derived from `OPNSENSE_API_SECRET` (HKDF-SHA256): the runner knows
the secret and thereby the public key, so it authenticates the firewall
before it sends the API credentials, without a copy of the certificate.

## Configuration

### Per run (GitHub)

| Input | Values | Default |
|---|---|---|
| `action` | `plan`, `apply`, `destroy` | – (required) |
| `rebuild_kubernetes` | replace the Kubernetes VMs: a new, empty cluster with the pinned versions (`plan`/`apply`) | off |

### Required (environment `production`)

| Name | Secret | Description |
|---|---|---|
| `STATE_PASSPHRASE` | yes | Passphrase of the OpenTofu state and plan encryption (at least 16 characters); keep a copy outside GitHub |
| `PM_API_URL` | secret | `https://10.10.10.10:8006/api2/json` (the host's LAN address: the host firewall only lets the runner in there), printed by `pve user` |
| `PM_API_TOKEN_ID` | secret | `iac@pve!iac-token`, printed by `pve user` |
| `PM_API_TOKEN_SECRET` | yes | API token secret, printed by `pve user` |
| `LXC_ROOT_PASSWORD` | yes | Root password of every LXC, at least 12 characters (console only; SSH is key-only) |
| `GRAFANA_ADMIN_PASSWORD` | yes | Grafana admin password (user `admin`); applied when Grafana creates its database |
| `RADIUS_SECRET` | yes | Shared secret of the RADIUS clients (APs, switches) in the LAN; 16+ characters of `A-Z a-z 0-9 . _ ~ + -` |
| `RADIUS_USER_PASSWORD` | yes | Password of the RADIUS user `homelab` (12+ characters, no quotes or backslashes) |
| `UNIFI_MONGO_PASSWORD` | yes | MongoDB password of the UniFi application (16+ characters of `A-Z a-z 0-9 . _ ~ -`); only read on the first start |
| `UNIFI_MONGO_ROOT_PASSWORD` | yes | MongoDB root password (same rules); only read on the first start |
| `MAIL_PASSWORD` | yes | Password of the mailbox `homelab@home.arpa` (12+ characters); set on every deploy |
| `POSTFIXADMIN_ADMIN_PASSWORD` | yes | Password of the PostfixAdmin superadmin `admin@home.arpa` (12+ characters); set on every deploy |
| `OPNSENSE_API_KEY` | yes | API key of the OPNsense user `pvelab` (only the trust, service status and Unbound pages), 20-128 characters of `A-Z a-z 0-9 + / = . _ -` (e.g. `openssl rand -base64 30`); the same value as for `pvelabctl pve opnsense` |
| `OPNSENSE_API_SECRET` | yes | Its secret, 32-72 characters; the same value as for `pvelabctl pve opnsense` (also used by *Renew certificates*) |
| `MAIL_RELAYHOST`, `MAIL_RELAY_USER`, `MAIL_RELAY_PASSWORD` | no | Smarthost for outgoing mail, e.g. `[smtp.example.com]:587` with login; empty = direct delivery |
| `PVE_NODE` | secret | Optional: node name, only needed if the host has several nodes (empty = the only node). A secret, not a run input, so it stays out of the public logs (GitLab: variable `PVE_NODE`) |
| `DESKTOP_PASSWORD` | yes | RDP password of user `desktop` on debian-vm (at least 12 characters, no sudo, no SSH; RDP only through the VPN) |
| `ADMIN_ALLOWED_SOURCES` | no | Break-glass: comma-separated IPv4 networks (e.g. `198.51.100.0/24`) that may reach Proxmox 22/8006 on its public address; empty = only through the VPN. Applied by `pve harden` (locally), compared by *Check the host hardening* |
| `PORTAINER_ADMIN_PASSWORD` | yes | Portainer CE admin password (user `admin`, at least 12 characters); becomes the Docker secret `portainer_admin_password`, used on Portainer's first start |

Local only, never in GitHub: `OPNSENSE_WG_SERVER_KEY`, `OPNSENSE_WG_PEER_KEY`
and `OPNSENSE_WG_PSK` (`pvelabctl wireguard keys`), read by
`pve opnsense` and `wireguard client-config`.

All values are environment secrets (none are variables, so nothing
installation-specific appears in public logs); Deploy also masks the
Proxmox node names (`pvelabctl ci mask-nodes`), which OpenTofu plans
show. GitLab uses the same names as CI/CD variables (masked). `GRAFANA_ADMIN_PASSWORD`, `PORTAINER_ADMIN_PASSWORD` and
`DESKTOP_PASSWORD` are only checked for `apply`.

### In the repository

| File | Content |
|---|---|
| `config/infrastructure.yml` | Host, bridges, DNS domain (`network.domain`), templates, OPNsense, runner, every LXC/VM incl. Ansible `groups` and DNS names (`dns_names`) |
| `config/opnsense-config.xml` | Complete OPNsense configuration (imported from the config ISO); addresses, networks, domain, VPN and the guests its rules name are placeholders filled from `config/infrastructure.yml` (`opnsense.lan_address`, `dmz_address`, `dmz_bridge`, `wireguard`, the groups `clients`, `alloy_gateway`, `webservers`) |
| `config/portainer-agent-stack.yml` | Docker Swarm stack: Portainer CE with an agent on every node; deployed by Ansible (role `portainer`) on the first swarm manager (`PORTAINER_NODE_ID`), UI on 9443 (HTTPS only, lab certificate) |
| `tofu/versions.tf` | State backend (PostgreSQL on the runner, `PG_CONN_STR`) and state encryption |
| `ansible/inventory/group_vars/all.yml` | Endpoints from the inventory, Grafana password (from env) |
| `ansible/roles/*/defaults/main.yml` | Pinned versions, ports, retention (`mimir_retention` 30d, `loki_retention` 168h) |

## Usage

### GitHub Actions

| Workflow | Trigger | Runner | Jobs |
|---|---|---|---|
| `CI` (`ci.yml`) | push to `main`, pull requests | GitHub-hosted | `go`, `lint`, `test` |
| `Deploy` (`deploy.yml`) | manual (`workflow_dispatch`) | self-hosted `proxmox-runner` | `deploy` |
| `Renew certificates` (`renew-certs.yml`) | weekly (Mondays, 03:17 UTC), manual | self-hosted `proxmox-runner` | `renew` (only the certificate tasks, environment `production` for the OPNsense API credentials; inventory of the last `apply`) |
| `Release` (`release.yml`) | tag `v*.*.*` | GitHub-hosted | `release` (pvelabctl archives for Linux/macOS/Windows + `SHA256SUMS`) |

- `plan` - shows the changes, nothing is modified.
- `apply` - plan + apply, Ansible, metric server registration, metrics
  and host hardening check.
- `destroy` - removes the OpenTofu-managed VMs/LXCs except the
  protected ones (Vault, Mimir, Loki: data OpenTofu cannot recreate);
  `pvelabctl pve teardown` removes those too.

Runs are serialised (`concurrency: deploy-production`), the renewal
included. GitHub mails the repository owner when a scheduled run fails.

### GitLab CI (alternative)

Same jobs in `ci/gitlab-ci.yml` (set it under *Settings → CI/CD → General
pipelines → CI/CD configuration file*). Deploy jobs run on the shell runner with
tag `proxmox-runner` (`pvelabctl pve runner --ci gitlab`, mark it
*protected*); the validate jobs need a second runner with tag
`pvelab-validate` that has no access to the lab. Create the CI/CD
variables as *masked* and *protected* with environment scope
`production`, and protect `main`, so validate jobs and other branches
never receive them: `validate:lint`,
`validate:test` → `tofu:apply` → `ansible:deploy` on every push to
`main`; `tofu:destroy` manually or via *Operate → Environments →
production → Stop*. Certificate renewal: a pipeline schedule on `main`
(*Build → Pipeline schedules*, weekly, e.g. `17 3 * * 1`) with variable
`PVELAB_TASK=renew-certs` runs only `pki:renew`.

## Operations

### WireGuard VPN

The admin peer (`10.10.30.2`) reaches every lab network and the Proxmox
host; Unbound on OPNsense resolves the lab names for it.

```bash
set -a; . ~/.config/pvelab-secrets; set +a   # OPNSENSE_WG_*, OPNSENSE_WAN_ADDRESS
pvelabctl wireguard client-config -o pvelab.conf
qrencode -t ansiutf8 < pvelab.conf   # phone; desktop: import the file
rm pvelab.conf                       # it holds the peer's private key
```

Then `https://10.10.10.10:8006` (Proxmox), `ssh root@10.10.10.10`, RDP to
`10.10.10.100` and the web interfaces below work through the tunnel. New
keys (`wireguard keys` into a fresh file) take effect with a re-created
OPNsense.

### Upgrade of an existing lab

An OPNsense created before the WireGuard version keeps its old rules
(WAN forwards for SSH, RDP and Grafana, root API key) - the deploy does
not rewrite the firewall. Order:

1. Secrets: `pvelabctl wireguard keys -o ~/.config/pvelab-secrets`
   (local), optionally `ADMIN_ALLOWED_SOURCES`; keep `PM_API_URL` for now.
2. Re-create OPNsense: `qm stop 999 && qm destroy 999` on the host, then
   `pvelabctl pve opnsense` (new config: VPN, user `pvelab`, no
   forwards). On the runner delete `~/.cache/pvelab/opnsense-enrolled`.
3. *Deploy → apply*: Grafana, the gateway, Mimir and Loki get their new
   VMIDs and addresses (their history is lost); a second *apply* helps if
   a new VMID was still taken by an old guest.
4. `pvelabctl pve user` (API certificate with the LAN address, prints
   the new `PM_API_URL`) - set the secret.
5. Test the VPN, then `pvelabctl pve harden` through it.

### Day-to-day

- **Change the lab**: edit `config/infrastructure.yml`, open a PR, merge,
  run *Deploy → plan*, then *apply*.
- **DNS names**: add a name to `dns_names` of a guest (lower-case letters,
  digits, hyphens, unique) and run *apply*: the name is added to Unbound,
  the next certificate check reissues the certificate with the new name.
  `pvelabctl opnsense dns-sync --check --ca ~/.cache/pvelab/homelab-root-ca.pem`
  on the runner shows the differences. Containers use their gateway as
  resolver (search domain `home.arpa`); the VMs keep the resolver of
  cloud-init and send `home.arpa` to the gateway (systemd-resolved).
- **Web interfaces** (all HTTPS with a Vault certificate; Firefox on
  debian-vm trusts the root CA through an enterprise policy). Typing the
  name is enough: `http://<name>.home.arpa` (port 80) and
  `https://<name>.home.arpa` (port 443, lab certificate) redirect to the
  HTTPS URL below. The names resolve for every client that uses OPNsense
  as DNS server (`10.10.10.1` in the LAN, `10.10.20.1` in the DMZ; all
  guests do).

  | Service | URL | Reachable from |
  |---|---|---|
  | Grafana | `https://grafana.home.arpa:3000` | LAN, VPN |
  | nginx | `https://www.home.arpa`, WAN `https://203.0.113.10:8443` | LAN, DMZ, WAN |
  | PostfixAdmin | `https://mail.home.arpa` (also `postfixadmin.home.arpa`) | LAN, DMZ |
  | Portainer CE | `https://portainer.home.arpa:9443` | LAN |
  | Headlamp | `https://headlamp.home.arpa:30080` (every k8s node) | LAN |
  | Vault | `https://vault.home.arpa:8200` | LAN |
  | UniFi | `https://unifi.home.arpa:8443` | LAN |
  | Mimir, Loki (API, status pages) | `https://mimir.home.arpa:9009`, `https://loki.home.arpa:3100/services` (Loki has no start page; `loki.home.arpa` leads there) | LAN, Grafana |
  | OPNsense | `https://opnsense.home.arpa` | debian-vm and the VPN peer |

  Every guest also answers as `<hostname>.home.arpa` (e.g.
  `grafana-lxc.home.arpa`), and the addresses (e.g. `10.10.10.150`) work
  as before: they are in the certificates as well.
  Clients without the lab root CA (e.g. a VPN laptop) see a browser
  warning until they import it.
- **Grafana**: datasources
  `Mimir` and `Loki` (HTTPS), dashboards *Monitoring* (Proxmox, PromQL) and
  *Logging* are provisioned. Host metrics of every guest are in Mimir
  (`node_*`, label `instance`).
- **Desktop (debian-vm)**: XFCE with Firefox ESR via RDP on
  `10.10.10.100:3389` through the VPN (e.g. *Windows App* on macOS,
  `mstsc` on Windows, Remmina on Linux), user `desktop` with
  `DESKTOP_PASSWORD` (TLS only). On first connect compare the certificate
  fingerprint with the one the Deploy log prints (task *Show the RDP
  certificate fingerprint*). Besides the VPN peer it is the only client
  that may open the OPNsense GUI.
- **Docker Swarm / Portainer**: Portainer CE on
  `https://10.10.10.118:9443` (LAN only, no port forward; e.g. from
  debian-vm), user `admin` with `PORTAINER_ADMIN_PASSWORD` (passed as
  Docker secret `portainer_admin_password`, Portainer creates the admin on
  its first start; changing the secret later does not change the admin).
  Acceptance: `docker node ls` shows both nodes *Ready*,
  `systemctl status ingress-sbox-ipforward` is *active (exited)* on both,
  Portainer shows the swarm with both agents.
- **Kubernetes / Headlamp**: Headlamp on `https://10.10.10.120:30080`
  (LAN/VPN, TLS secret `headlamp-tls`); log in with a short-lived token
  (1 hour) from the control plane, e.g. on the runner (`pct enter 10011`
  on the host, then as user `runner`):
  `ssh -i ~/.ssh/ansible_id_ed25519 debian@10.10.10.120 sudo kubectl -n headlamp create token headlamp-viewer`
  (read-only, ClusterRole `view`) or `... create token headlamp-admin`
  (`cluster-admin`). The Headlamp pod itself has no cluster rights.
  `kubectl` works on k8s-master-01 for `root` and `debian`. Acceptance:
  `kubectl get nodes` shows both nodes *Ready*, `kubectl -n kube-system get
  pods -l k8s-app=cilium` all *Running*. Pods use `10.244.0.0/16`,
  services `10.96.0.0/12` (no overlap with the lab networks).
  **Kubernetes upgrade** (new `kubernetes_version`, Cilium or Headlamp
  versions in the roles): *Deploy → apply* with `rebuild_kubernetes`
  replaces both VMs with a fresh cluster - workloads and their data are
  gone, so keep them in Git. Without the option an existing cluster keeps
  its version.
- **PKI**: Vault UI and API on `https://10.10.10.160:8200`. The root CA
  is in the trust store of every guest and in
  `~/.cache/pvelab/homelab-root-ca.pem` on the runner; import it into
  clients (browsers, Wi-Fi profiles). The unseal key and the root token
  are in `/root/vault-init.json` on vault-lxc.
- **RADIUS**: clients in `10.10.10.0/24` with `RADIUS_SECRET`; user
  `homelab` / `RADIUS_USER_PASSWORD`. In UniFi: *Settings → Profiles →
  RADIUS* with `10.10.10.161`, then a WPA2/3-Enterprise network; clients
  verify the server certificate against the root CA.
- **UniFi**: `https://10.10.10.162:8443` (Vault certificate, in the
  keystore `/opt/unifi/config/data/keystore`);
  devices adopt via `http://10.10.10.162:8080/inform`. Changing a MongoDB
  password later: change it in MongoDB (`db.changeUserPassword`), in the
  secret and in `/opt/unifi/config/data/system.properties`, then rerun
  the deploy.
- **Certificate renewal**: server certificates last 90 days. *Renew
  certificates* (weekly) and every `apply` reissue those in their last
  30 days and reload the services (Vault, FreeRADIUS, UniFi, Postfix,
  Dovecot, nginx, Grafana, Mimir, Loki, the Alloy gateway, Portainer,
  Headlamp; OPNsense through its API; an already expired OPNsense lab
  certificate is accepted for this renewal only). Each guest exports the expiry (`homelab_cert_not_after_seconds`, hourly).
  Grafana (folder *Homelab*) mails `homelab@home.arpa`: *Lab certificate
  expires soon* below 21 days (or without any data), *Lab certificate
  metric missing* when a certificate guest has not reported for 3 hours.
  The blackbox probes of the gateway add *Service probe failed* (a web
  interface or mail port unreachable for 10 minutes), *Served certificate
  expires soon* (below 14 days, also for OPNsense) and *Proxmox metrics
  missing* (no Proxmox series for 15 minutes).
  Other notification policies of Grafana are not changed.
- **Backups**: `pvelabctl pve backup-job` creates the vzdump job `pvelab`
  (*Datacenter → Backup*) from `backup` in `config/infrastructure.yml`:
  runner, Vault, Mimir and Loki, daily, 7 daily and 4 weekly kept. Inside, the runner
  keeps a state dump per weekday and Vault 14 daily Raft snapshots
  (`/var/backups/vault`, written by `pvelabctl guest vault snapshot`). Restore Vault by restoring the container from
  the vzdump backup: it contains the data, the snapshots and
  `/root/vault-init.json` (unseal key, root token), so it unseals itself.
  A Raft snapshot alone needs that same file: on the original Vault,
  `vault operator raft snapshot restore` with its root token. On a newly
  initialised Vault, unseal it and log in with its **new** root token,
  run `vault operator raft snapshot restore -force`, then unseal with the
  **original** key and put the original `vault-init.json` back for the
  unseal service.
- **Mail**: `homelab@home.arpa` / `MAIL_PASSWORD` on `10.10.20.160`,
  IMAPS 993 and submission 587 (STARTTLS, login required). Reachable from
  LAN and DMZ; no WAN port forward. Grafana sends its alerts there
  (submission, same login). `abuse@`, `hostmaster@`, `postmaster@` and
  `webmaster@` are aliases of it.
- **PostfixAdmin**: `https://10.10.20.160`; an upgrade
  (`mail_postfixadmin_version`) unpacks the new release next to the old
  one, switches the symlink `current` and keeps only the previous release
  (with its own `templates_c` cache) for a rollback. Superadmin `admin@home.arpa`
  / `POSTFIXADMIN_ADMIN_PASSWORD`; domains, mailboxes and aliases created
  there work right away (Postfix and Dovecot read the same PostgreSQL
  database `postfixadmin`; mail under `/var/vmail/<domain>/<user>`).
  Passwords are stored as `{ARGON2ID}` hashes. Every deploy resets the
  passwords of `admin@home.arpa` and `homelab@home.arpa` to the secrets;
  other accounts are not touched. `setup.php` is blocked (the schema and
  the superadmin come from Ansible).
- **Teardown**: *Deploy → destroy*, then `pvelabctl pve teardown` removes
  the protected guests (Vault, Mimir, Loki), runner, OPNsense, templates, the bridges it created (comment contains
  `[pvelab]`; others are kept), IaC user/role, config ISO and the metric
  server entry. Only guests whose VMID **and** name match the
  declaration (and VM templates named `templates.vm_name` on the node) are
  destroyed. The state database goes with the runner container: copy a
  dump from `/var/backups/tofu-state` first if you need it. The SSH key
  authorized by `pve ssh-key` is kept (remove it from
  `/root/.ssh/authorized_keys` on the host when it is no longer needed).
  Teardown removes OPNsense and with it the VPN: it refuses to run over
  the LAN address or while the host firewall only allows the VPN - set
  `ADMIN_ALLOWED_SOURCES` and run `pve harden` first (or switch the
  firewall off). The firewall objects of `pve harden` stay.
- **State recovery**: restore the latest dump from
  `/var/backups/tofu-state` (or the runner container from its vzdump) with
  `pg_restore`; the same `STATE_PASSPHRASE` decrypts it.
- **New runner container**: keep the Ansible key, or the guests no longer
  accept the runner (the VM only gets a new key through cloud-init, which
  does not remove the old one). Copy `~/.ssh/ansible_id_ed25519` from the
  old runner to your workstation (`pct pull 10011
  /home/runner/.ssh/ansible_id_ed25519 ./ansible_id_ed25519` on the host,
  then keep it 0600 outside the repository), then `pvelabctl pve runner
  --ansible-key-file ./ansible_id_ed25519`: the key goes straight into the
  container (0600, owner `runner`), never into GitHub, arguments or logs.
- **Host restart**: OPNsense starts first (startup order 1, 30 s delay),
  then the runner (2), then the OpenTofu guests.
- **Rotate the OPNsense API secret**: *System → Access → Users → pvelab →
  API keys* (from debian-vm) create a new key, store key and secret as
  `OPNSENSE_API_KEY`/`OPNSENSE_API_SECRET`, delete the old key. A
  re-created firewall takes the values from the secrets.
- **Change `network.domain`**: the Vault role and the intermediate CA are
  bound to the domain, so the lab needs a new PKI: on the host `pct set
  10160 --protection 0`, `pct stop 10160`, `pct destroy 10160`; delete
  `~/.cache/pvelab/opnsense-enrolled` on the runner and re-create OPNsense
  (`pvelabctl pve opnsense`; its certificate is from the old CA); run
  *apply* (new Vault, new certificates everywhere); `pvelabctl pve harden`
  (new root CA on the host); import the new root CA on your clients.

## Security

- WireGuard: OPNsense passes VPN traffic only to the networks in
  `opnsense.wireguard.routes` (alias `VPNRoutes`), the same list the peer
  configuration routes.
- Runtime secrets live only in the GitHub environment / GitLab CI
  variables; the WireGuard keys and the Ansible key backup only on the
  admin workstation.
- Proxmox host (`pvelabctl pve harden`): Proxmox firewall with incoming
  policy DROP - SSH and web UI from the VPN (ipset `management`), the API
  from the runner (`pvelab-runner`) and the break-glass networks
  (`pvelab-admin`), then a managed DROP for 22/8006 from anywhere else,
  ahead of all other rules (an unrelated ACCEPT rule cannot reopen them);
  rpcbind, spiceproxy and everything else closed. The firewall settings
  are cluster-wide: `harden` refuses a cluster with more than one node.
  A failed rerun keeps a still-reachable host's firewall on.
  sshd keys only (`PermitRootLogin prohibit-password`), no forwarding,
  `MaxAuthTries 3`; fail2ban on SSH and the web UI log-in; daily Debian
  security updates; no ICMP redirects; the IaC token expires after a year
  (`pve user --rotate` renews it). Every deploy compares the firewall
  read-only and warns about differences.
- `pvelabctl` pins the API certificate after asking (or via
  `--fingerprint`) before it sends the root password; in the deploy, the
  optional secret `PVE_FINGERPRINT` pins it for the token; SSH host keys are
  checked against `~/.ssh/known_hosts` (trust on first use). OpenTofu
  verifies the API certificate against the Proxmox root CA, which
  `pvelabctl pve runner` (or `pve runner-ca`) adds to the runner's trust
  store; `TF_VAR_pm_api_insecure=true` turns the check off.
- Ansible checks the SSH host keys of the guests (`accept-new` with
  `~/.ssh/known_hosts_pvelab`); OpenTofu removes the entry of a guest it
  creates or replaces, so a changed key of an existing guest fails the run.
- The workflows of this repository use the self-hosted runner only for
  Deploy and Renew certificates on `main` (Deploy: environment
  `production` only allows `main`; Renew: job condition on `main`); CI for
  pull requests runs on GitHub-hosted runners.
  The runner itself is registered for the whole repository, so a changed
  workflow in a pull request could target it: keep *Require approval for
  all external contributors* (Settings → Actions) and never approve
  workflow runs of fork pull requests that touch `.github/`.
- The API token (`iac@pve!iac-token`, expires after one year) is privilege-separated with its own
  ACL (role `IaCRole` on `/`) and has only what OpenTofu and the metric
  server registration need: guest allocation, configuration and
  power, storage space, bridge use, guest-agent read access and
  `Sys.Audit`/`Sys.Modify`; no user, pool, console, migration or guest
  command rights.
- The Ansible SSH key never leaves the runner; guests accept it only from
  `10.10.10.11`/`10.10.20.11` (`from=` option); root SSH logins on the
  containers are key-only.
- The state contains `LXC_ROOT_PASSWORD`; OpenTofu encrypts state and plan
  files (AES-GCM, key from `STATE_PASSPHRASE` via PBKDF2) before they reach
  PostgreSQL, which only listens on its Unix socket in the runner container.
- `config/opnsense-config.xml` holds placeholders only; the root password
  hash, the API key with the hash of its secret, the WireGuard keys, the
  WAN addresses and the initial WebGUI key are filled in at deploy time.
  The API key belongs to the user `pvelab` (random password, no GUI
  log-in), which may only use the trust, service status and Unbound pages;
  `root` has no API key. The resulting
  config ISO on the host contains them;
  `pvelabctl pve opnsense-eject` deletes it after the import.
- The runner sends the OPNsense API credentials only to a server that
  proves the lab certificate (chain to the root CA, valid for
  `10.10.10.1`) or, until the lab certificate is installed, the initial
  key derived from `OPNSENSE_API_SECRET`; any other certificate is refused
  before the request. After the installation the runner writes
  `~/.cache/pvelab/opnsense-enrolled` and no longer accepts the initial
  key (delete the file once after re-creating the firewall).
- PostfixAdmin, Postfix and Dovecot use the local PostgreSQL socket with
  peer authentication and a user map (`www-data` → owner `postfixadmin`,
  `postfix` → `mailrouter` without access to the password hashes,
  `dovecot` → `mailauth`, both read-only): no database passwords.
  Account passwords reach the mail server only through stdin (hashed
  with `doveadm pw`); the PHP-FPM pool is restricted to the PostfixAdmin
  directory (`open_basedir`) and only nginx may use its socket.
- Vault unseals itself from `/root/vault-init.json` on its container (one
  key share): convenient for a lab, but whoever gets root on vault-lxc or
  its backup (vzdump job `pvelab`) gets the CA keys - restrict access to
  the backup storage. Production setups use auto-unseal with an
  external KMS and do not keep the root token. CA private keys never
  leave Vault; server keys are written 0640 for the service group only.
- Downloads are pinned and checksum-verified (OpenTofu, tflint,
  golangci-lint, Go, GitHub runner); apt repositories use deb822 with a
  per-repository key; Grafana, Mimir, Loki, Alloy, nginx (nginx.org) and
  Docker CE are pinned, Vault, Dovecot and FreeRADIUS from their vendor
  repositories; PostgreSQL 19 (apt.postgresql.org) and PHP 8.6
  (packages.sury.org) are pinned to their major/minor branch and get
  patch releases with the upgrades; PostfixAdmin is the release tarball
  with a pinned SHA-256; Postfix comes from Debian 13 unpinned, so it
  gets Debian security updates;
  the Portainer, UniFi and MongoDB images by version and digest; Kubernetes
  (pkgs.k8s.io), containerd, Helm (checksum verified), Cilium and Headlamp
  are pinned as well. Docker is installed
  from its apt repository, not with the `get.docker.com` script.
- The redirects (`pvelabctl guest redirect`, ports 80 and 443) run as a
  dynamic systemd user with only `CAP_NET_BIND_SERVICE`; they only send a
  redirect to one of the host's own names, never to a host taken from the
  request. The certificate key reaches them as a systemd credential
  (`LoadCredential`), not through file permissions; a path unit restarts
  them when the certificate is renewed.
- Hardening (oriented on the CIS Debian benchmark and DISA STIG, as far
  as it fits a lab):
  - SSH on every guest: keys only, no X11/agent/TCP forwarding, 4 auth
    tries, dead-client detection (`ClientAlive*`), verbose logging.
  - Kernel of the VMs: no ICMP redirects or source routing, martians
    logged, `kptr_restrict`, `dmesg_restrict`, `ptrace_scope` 1
    (containers share the host kernel).
  - Daily Debian security updates (`unattended-upgrades`; pinned and held
    packages are left alone, no automatic reboot).
  - TLS 1.2 or newer on every service (Vault TLS 1.3), HSTS on nginx and
    PostfixAdmin (the interfaces on port 443), Grafana
    with secure cookies, CSP, no sign-up, anonymous
    access, gravatar, telemetry or external snapshots; Postfix without
    `VRFY`, HELO required, SASL only over TLS; PHP without
    `allow_url_fopen`.
  - The pvelabctl units that run as root (Vault unseal/snapshot,
    certificate metric) and the HTTP redirects run in a systemd sandbox.

  Not applied: FIPS-only cryptography, an `auditd` rule set, login
  banners, AppArmor profiles per service, user namespaces for Docker
  (Swarm and Portainer need the default).
- The telemetry endpoints (gateway, Mimir, Loki) use TLS but no
  authentication; they are only reachable inside the lab (the DMZ only
  reaches the gateway's agent ports).

## Design notes

- **Go instead of Bash**: one static binary for Linux/macOS, typed config,
  unit tests, the same tool for local host preparation and CI.
  The repository holds no shell or Python scripts: steps on the host and
  in the runner container are single commands run from Go (`pct exec`,
  every argument quoted), and the guests run `pvelabctl guest ...`
  (copied there by Ansible) from roles and systemd units. Exceptions are
  third-party: `installdependencies.sh`/`config.sh` of the GitHub runner,
  and one-line `sh -c` calls that move a token from stdin into the
  environment or write into the UniFi container as its user.
- **API first, SSH fallback**: everything with a Proxmox API endpoint uses
  it; `pvesh` over SSH takes the same paths when the API is unreachable.
  Only reads switch transports automatically - a write with an unknown
  outcome is never replayed.
- **Alloy gateway in its own container**: Proxmox and the agents only know
  the gateway; the backends can change without touching them, and a
  restarting Mimir does not take the receiver down.
- **Prometheus remote write for host metrics**: avoids the OTLP name
  translation (`_total` suffixes) for node exporter metrics; only Proxmox
  speaks OTLP.
- **Self-hosted runner**: the deploy needs the guests in LAN/DMZ, which
  only a runner inside the lab can reach.
- **PostgreSQL state on the runner**: both CI systems use the same
  runner, so the state lives next to them - no cloud dependency. The pg
  backend locks with advisory locks; S3-compatible stores need conditional
  writes for locking (Garage 2.6 ignores `If-None-Match`, tested).

## Limitations

- Mimir and Loki run as single processes with filesystem storage (backed
  up daily) - fine for the lab, not highly available.
- The Proxmox metric names come from the OpenTelemetry plugin of PVE 9.3
  (`proxmox_node_*`, `proxmox_vm_*`, `proxmox_storage_*`) and may change
  with a Proxmox release; the deploy check and the *Proxmox metrics
  missing* alert show it, the dashboard then needs new names.
- Portainer (LAN/VPN only) controls Docker on the swarm nodes; use a
  strong `PORTAINER_ADMIN_PASSWORD`. It runs on the first swarm manager
  only (its certificate lives there).
- The nginx demo site on WAN 8443 shows a certificate warning: the lab
  certificates contain the internal names and addresses, not the public
  IP.
- Changing `network.domain` needs a new PKI (procedure in
  [Operations](#day-to-day)).
- The mail server is internal by design: it delivers for `home.arpa`
  only and is not reachable from WAN (outgoing mail optionally through a
  smarthost). Public mail would need a real domain, MX/SPF/DKIM records
  and a publicly trusted certificate.

## Development

```bash
export YAMLLINT_CONFIG_FILE="$PWD/lint/yamllint.yml"  # yamllint + ansible-lint
export PATH="$(go -C go run ./cmd/pvelabctl tools install --dev | tr '\n' ':')$PATH"
(cd go && golangci-lint run ./... && go test -race ./...)
yamllint -s .
tofu fmt -check -recursive tofu
export TF_VAR_state_passphrase=not-a-secret-passphrase
tofu -chdir=tofu init -backend=false && tofu -chdir=tofu validate
(cd tofu && tflint --init && tflint && tofu test)
(cd ansible && ansible-lint)
```

| Path | Purpose |
|---|---|
| `go/` | `pvelabctl`: `cmd/pvelabctl`, `internal/{cli,config,guest,pve,sshx,tools}` with tests; `internal/guest` holds the helpers Ansible installs on the guests (`pvelabctl guest ...`) |
| `config/` | `infrastructure.yml`, `opnsense-config.xml`, `portainer-agent-stack.yml` |
| `tofu/` | `versions.tf`, `providers.tf`, `variables.tf`, `locals.tf`, `containers.tf`, `vms.tf`, `inventory.tf`, `outputs.tf`, `tests/` (mocked providers) |
| `ansible/` | `playbooks/site.yml`, `playbooks/renew-certs.yml`, `inventory/`, roles (`vault`, `pki_cert`, `pki_trust`, `freeradius`, `unifi`, `mail`, `mimir`, `loki`, `alloy_gateway`, `alloy_agent`, `grafana`, ...) |
| `.github/workflows/` | `ci.yml`, `deploy.yml`, `renew-certs.yml`, `release.yml` |
| `ci/gitlab-ci.yml` | GitLab CI fallback |
| `lint/yamllint.yml` | yamllint configuration (also used by ansible-lint) |

## License

[MIT](LICENSE). `ansible/roles/grafana/files/loki-dashboard.json` is based
on the Grafana community dashboard
[18042](https://grafana.com/grafana/dashboards/18042) and remains subject
to its author's terms.
