<p align="center">
  <img src=".github/assets/banner.svg" alt="proxmox-homelab-services - a Proxmox VE homelab as code: OPNsense with LAN and DMZ, Vault PKI, RADIUS, UniFi, mail and observability" width="100%">
</p>

<p align="center">
  <a href="https://github.com/benascode/proxmox-homelab-services/actions/workflows/ci.yml"><img src="https://github.com/benascode/proxmox-homelab-services/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/go-1.27.4-00ADD8?logo=go&logoColor=white" alt="Go 1.27.4">
  <img src="https://img.shields.io/badge/opentofu-1.13.11-FFDA18?logo=opentofu&logoColor=black" alt="OpenTofu 1.13.11">
  <img src="https://img.shields.io/badge/ansible--core-2.22.0-1A1A1A?logo=ansible&logoColor=white" alt="ansible-core 2.22.0">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/proxmox%20VE-9.3+-E57000?logo=proxmox&logoColor=white" alt="Proxmox VE 9.3+">
  <img src="https://img.shields.io/badge/debian-13-A81D33?logo=debian&logoColor=white" alt="Debian 13">
  <img src="https://img.shields.io/badge/opnsense-firewall-D94F00?logo=opnsense&logoColor=white" alt="OPNsense">
  <img src="https://img.shields.io/badge/vault-2.2.2-FFEC6E?logo=vault&logoColor=black" alt="Vault 2.2.2">
  <img src="https://img.shields.io/badge/postgresql-19-4169E1?logo=postgresql&logoColor=white" alt="PostgreSQL 19">
  <img src="https://img.shields.io/badge/opentelemetry-OTLP-425CC7?logo=opentelemetry&logoColor=white" alt="OpenTelemetry">
  <img src="https://img.shields.io/badge/grafana-13.3.2-F46800?logo=grafana&logoColor=white" alt="Grafana 13.3.2">
  <img src="https://img.shields.io/badge/kubernetes-1.37.3-326CE5?logo=kubernetes&logoColor=white" alt="Kubernetes 1.37.3">
  <img src="https://img.shields.io/badge/docker-swarm-2496ED?logo=docker&logoColor=white" alt="Docker Swarm">
  <img src="https://img.shields.io/badge/unifi-10.6.109-0559C9?logo=ubiquiti&logoColor=white" alt="UniFi 10.6.109">
  <img src="https://img.shields.io/badge/github%20actions-CI%2FCD-2088FF?logo=githubactions&logoColor=white" alt="GitHub Actions">
  <img src="https://img.shields.io/badge/gitlab%20ci-fallback-FC6D26?logo=gitlab&logoColor=white" alt="GitLab CI">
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
  OPNsense with imported config, self-hosted CI runner, full teardown.
  Uses the Proxmox API, falls back to `pvesh` over SSH.
- **Single source of truth**: `config/infrastructure.yml` declares host,
  bridges, templates, runner and every VM/LXC; `pvelabctl` and OpenTofu
  both read it.
- **Infrastructure as code**: OpenTofu (bpg/proxmox) creates the guests
  and writes a YAML Ansible inventory with the groups from the declaration.
- **Configuration management**: Ansible roles for Mimir, Loki, the Alloy
  gateway, an Alloy agent on every guest, NGINX and Grafana (datasources
  and dashboards provisioned); Mimir, Loki, Alloy and Grafana pinned and
  held.
- **Desktop client**: debian-vm gets XFCE, Firefox ESR and xrdp; RDP via
  the WAN port forward 3389 gives a browser inside the LAN.
- **Docker Swarm with Portainer CE**: a manager and a worker LXC get Docker
  CE (official apt repository, pinned and held), form a swarm (incl. the
  LXC ingress IP forwarding fix) and run Portainer CE with an agent on
  every node (`config/portainer-agent-stack.yml`, images pinned by digest).
- **Kubernetes with kubeadm**: a control plane and a worker VM with
  containerd, Cilium as CNI and Headlamp as web UI (NodePort); Kubernetes
  packages, containerd, Helm and both charts pinned.
- **Lab PKI with Vault**: a root and an intermediate CA in Vault (raft,
  single node, unseals itself); every guest trusts the root CA, and the
  roles request 90-day server certificates for `<host>.home.arpa`; a
  weekly workflow renews them 30 days before expiry, and Grafana mails
  an alert if one gets within 21 days of expiry or a guest stops
  reporting it.
- **Network services**: FreeRADIUS (WPA-Enterprise via PEAP/TTLS with a
  Vault certificate), the UniFi Network Application with MongoDB (also
  with a Vault certificate), and a
  mail server in the DMZ (Postfix + Dovecot, one mailbox, optional
  smarthost).
- **Proxmox metrics via OpenTelemetry**: the Proxmox VE 9.3 OpenTelemetry
  metric server pushes OTLP to the Alloy gateway, which forwards to Mimir.
- **Two CI systems, one toolchain**: GitHub Actions (lead) and GitLab CI
  (fallback) run the same `pvelabctl`, tool versions and variable names.
- **Release archives**: tagging `vX.Y.Z` builds `pvelabctl` for Linux,
  macOS and Windows (amd64, arm64) as `.tar.gz` / `.zip`.
- **Backups**: a vzdump job (`pvelabctl pve backup-job`) for the guests
  OpenTofu cannot recreate - the runner with the state database and its
  daily dumps, and Vault with a daily Raft snapshot.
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
  P -->|OTLP metrics| GW[Alloy gateway<br/>10.10.10.150]
  C -->|logs + host metrics<br/>Alloy agents| GW
  GW --> MI[(Mimir)]
  GW --> LO[(Loki)]
  MI --> GR[Grafana]
  LO --> GR
```

1. `pvelabctl pve ...` (run locally) prepares the host: IaC API user,
   bridges `vmbr1`/`vmbr2`, templates, OPNsense and the CI runner.
2. A deploy run on the runner executes `tofu apply`: one LXC/VM per
   entry in `config/infrastructure.yml`, the Ansible SSH key restricted to
   the runner's addresses, inventory `ansible/inventory/hosts.yml`.
3. Ansible configures Mimir and Loki, then the Alloy gateway, NGINX, the
   Alloy agents on all other guests and finally Grafana.
4. `pvelabctl metrics register` registers the gateway as Proxmox
   OpenTelemetry metric server (`otel-gateway`, OTLP/HTTP port 4318).

Telemetry flow:

| Source | Protocol | Gateway port | Backend |
|---|---|---|---|
| Proxmox VE (node, guests, storage) | OTLP/HTTP (JSON, gzip) | 4318 | Mimir (`/otlp`) |
| Alloy agents: journal + `/var/log` | Loki push | 3100 | Loki |
| Alloy agents: host metrics (node exporter) | Prometheus remote write | 9090 | Mimir |
| Gateway itself | – | – | Loki / Mimir |

## Network plan

| Bridge | Network | Role | Gateway |
|---|---|---|---|
| `vmbr0` | `203.0.113.0/24` | WAN | `203.0.113.1` |
| `vmbr1` | `10.10.10.0/24` | LAN (host `10.10.10.10`) | `10.10.10.1` (OPNsense) |
| `vmbr2` | `10.10.20.0/24` | DMZ | `10.10.20.1` (OPNsense) |

| VM / CT | VMID | Address | Network | Type | Created by |
|---|---|---|---|---|---|
| opnsense-firewall | 999 | WAN `203.0.113.10`, LAN `10.10.10.1`, DMZ `10.10.20.1` | vmbr0/1/2 | VM | `pvelabctl pve opnsense` |
| runner-ansible-lxc | 10011 | `10.10.10.11/24`, `10.10.20.11/24` | vmbr1/2 | LXC | `pvelabctl pve runner` |
| debian-vm | 10100 | `10.10.10.100/24` | LAN | VM (cloud-init), XFCE desktop via RDP | OpenTofu + Ansible |
| alloy-gw-lxc | 10150 | `10.10.10.150/24` | LAN | LXC | OpenTofu |
| mimir-lxc | 10151 | `10.10.10.151/24` | LAN | LXC | OpenTofu |
| loki-lxc | 10152 | `10.10.10.152/24` | LAN | LXC | OpenTofu |
| nginx-lxc | 20100 | `10.10.20.100/24` | DMZ | LXC | OpenTofu |
| swarm-manager-01 | 10118 | `10.10.10.118/24` (DNS 1.1.1.1) | LAN | LXC, Docker Swarm manager + Portainer CE | OpenTofu + Ansible |
| swarm-worker-01 | 10119 | `10.10.10.119/24` (DNS 1.1.1.1) | LAN | LXC, Docker Swarm worker | OpenTofu + Ansible |
| k8s-master-01 | 10120 | `10.10.10.120/24` | LAN | VM, Kubernetes control plane + Headlamp (NodePort 30080) | OpenTofu + Ansible |
| k8s-worker-01 | 10121 | `10.10.10.121/24` | LAN | VM, Kubernetes worker | OpenTofu + Ansible |
| grafana-lxc | 20150 | `10.10.20.150/24` | DMZ | LXC | OpenTofu |
| vault-lxc | 10160 | `10.10.10.160/24` | LAN | LXC, Vault PKI (root + intermediate CA), HTTPS 8200 | OpenTofu + Ansible |
| radius-lxc | 10161 | `10.10.10.161/24` | LAN | LXC, FreeRADIUS (PEAP/TTLS) | OpenTofu + Ansible |
| unifi-lxc | 10162 | `10.10.10.162/24` | LAN | LXC, UniFi Network Application + MongoDB (Docker), HTTPS 8443 | OpenTofu + Ansible |
| mail-lxc | 20160 | `10.10.20.160/24` | DMZ | LXC, Postfix (submission 587) + Dovecot (IMAPS 993) | OpenTofu + Ansible |

OPNsense (`config/opnsense-config.xml`), port forwards on WAN:

| WAN port | Target | Service |
|---|---|---|
| 22 | `10.10.10.100:22` | SSH to debian-vm |
| 3389 | `10.10.10.100:3389` | RDP to debian-vm (XFCE, Firefox ESR) |
| 3000 | `10.10.20.150:3000` | Grafana |
| 8443 | `10.10.20.100:80` | NGINX |

DMZ → LAN rules: agents → gateway (3100, 9090), Grafana → Mimir (9009)
and Loki (3100); everything else from the DMZ to the LAN is blocked (and
logged) before the rule "DMZ allow Internet".

The client VM accepts only the runner's Ansible key; add operator keys
with `ssh_keys: ["ssh-ed25519 ..."]` under its entry in
`config/infrastructure.yml` to use the WAN SSH forward.

## Requirements

| What | Details |
|---|---|
| Proxmox VE | 9.3 or newer (OpenTelemetry metric server) on a dedicated server, root access |
| Workstation | `pvelabctl` (release binary for Linux, macOS or Windows, or `go run`); network access to the host on 8006 (API) and/or 22 (SSH) |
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
# WAN side and root password of OPNsense (checked before setup changes anything)
export OPNSENSE_WAN_ADDRESS=<address> OPNSENSE_WAN_PREFIX=<prefix> OPNSENSE_WAN_GATEWAY=<gateway>
read -rs OPNSENSE_ROOT_PASSWORD && export OPNSENSE_ROOT_PASSWORD
pvelabctl pve ssh-key   # once: creates ~/.ssh/iac, authorizes it (root password)
pvelabctl pve setup     # user, bridges, LXC + VM template, OPNsense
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
   password, then prints `PM_API_URL`, `PM_API_TOKEN_ID` and
   `PM_API_TOKEN_SECRET` - store them as secrets (see below). A rerun keeps
   an existing token (CI stays valid); `pve user --rotate` replaces it. It also
   updates LXC template and VM template ID in `config/infrastructure.yml`;
   commit that change if it differs.
2. Start OPNsense (VM 999), press a key in the Proxmox console when
   `opnsense-importer` asks and choose `cd0`; the config is imported.
   Then remove the ISO (it holds the root password hash and the WebGUI
   key): `pvelabctl pve opnsense-eject`.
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
   `UNIFI_MONGO_ROOT_PASSWORD`, `MAIL_PASSWORD` (rules in
   [Required](#required-environment-production)).
6. In GitHub: *Actions → Deploy → Run workflow → `apply`*.

Every step is also a single command (`pvelabctl pve --help`):

| Command | Access |
|---|---|
| `pve ssh-key` | SSH (password once) |
| `pve user [--rotate]` | API |
| `pve bridges` | API |
| `pve vm-template` | API + SSH (`virt-customize`) |
| `pve lxc-template` | API (+ SSH `pveam update`) |
| `pve opnsense [--image-url]` | API + SSH (image, config ISO) |
| `pve runner [--ci github\|gitlab] [--url]` | API + SSH (`pct exec`) |
| `pve state-db` | API + SSH (`pct exec`): PostgreSQL 19 for the state in the runner container |
| `pve opnsense-eject` | API: empty the CD drive, delete the config ISO |
| `pve runner-register [--url]` | API + SSH (`pct exec`): move the runner to another repository |
| `pve runner-ca` | API + SSH (`pct exec`): trust the Proxmox root CA in the runner |
| `pve backup-job` | API: vzdump job `pvelab` from `backup` in the declaration (runner, Vault) |
| `pve teardown` | API |
| `infra sync` | API |
| `metrics register [--gateway]` | API token (CI) |
| `tools install [--dev]` | – |
| `guest vault init\|unseal\|snapshot\|issue\|token`, `guest cert check\|metrics`, `guest keystore check`, `guest wait-path` | on the guests (installed by Ansible, called by roles and systemd units) |

Global flags: `--transport auto|api|ssh` (default `auto`: API, falls back
to `pvesh` over SSH when the API is not usable), `--fingerprint` /
`PVE_FINGERPRINT` (API certificate pin), `--yes`, `--config`,
`--host` / `PVE_HOST`, `--node` / `PVE_NODE`.
Non-interactive use: `PVE_PASSWORD`, `PVE_SSH_PASSWORD`, `RUNNER_TOKEN`.

**Another Proxmox host**: `--host` overrides `proxmox.host`; the node is
taken from `--node` / `PVE_NODE` (Deploy: input `pve_node`), else the only node of the
host. Everything else (bridges, VMIDs, storage names `local`/`local-lvm`)
is the same lab. The WAN side of OPNsense (address, prefix, gateway) and
its root password come from the secrets `OPNSENSE_WAN_ADDRESS`,
`OPNSENSE_WAN_PREFIX`, `OPNSENSE_WAN_GATEWAY` and `OPNSENSE_ROOT_PASSWORD`;
`pvelabctl pve opnsense` fills them into `config/opnsense-config.xml` and
generates a new self-signed web GUI certificate.

## Configuration

### Per run (GitHub)

| Input | Values | Default |
|---|---|---|
| `action` | `plan`, `apply`, `destroy` | – (required) |
| `pve_node` | node name, only needed if the host has several nodes (GitLab: variable `PVE_NODE` when running the pipeline) | empty = the only node of the host |

### Required (environment `production`)

| Name | Secret | Description |
|---|---|---|
| `STATE_PASSPHRASE` | yes | Passphrase of the OpenTofu state and plan encryption (at least 16 characters); keep a copy outside GitHub |
| `PM_API_URL` | secret | `https://<host>:8006/api2/json`, printed by `pve user` |
| `PM_API_TOKEN_ID` | secret | `iac@pve!iac-token`, printed by `pve user` |
| `PM_API_TOKEN_SECRET` | yes | API token secret, printed by `pve user` |
| `LXC_ROOT_PASSWORD` | yes | Root password of every LXC, at least 12 characters (console only; SSH is key-only) |
| `GRAFANA_ADMIN_PASSWORD` | yes | Grafana admin password (user `admin`); applied when Grafana creates its database |
| `RADIUS_SECRET` | yes | Shared secret of the RADIUS clients (APs, switches) in the LAN; 16+ characters of `A-Z a-z 0-9 . _ ~ + -` |
| `RADIUS_USER_PASSWORD` | yes | Password of the RADIUS user `homelab` (12+ characters, no quotes or backslashes) |
| `UNIFI_MONGO_PASSWORD` | yes | MongoDB password of the UniFi application (16+ characters of `A-Z a-z 0-9 . _ ~ -`); only read on the first start |
| `UNIFI_MONGO_ROOT_PASSWORD` | yes | MongoDB root password (same rules); only read on the first start |
| `MAIL_PASSWORD` | yes | Password of the mailbox `homelab@home.arpa` (12+ characters) |
| `MAIL_RELAYHOST`, `MAIL_RELAY_USER`, `MAIL_RELAY_PASSWORD` | no | Smarthost for outgoing mail, e.g. `[smtp.example.com]:587` with login; empty = direct delivery |
| `DESKTOP_PASSWORD` | yes | RDP password of user `desktop` on debian-vm (at least 12 characters, no sudo, no SSH); reachable from WAN, so use a long random password |
| `PORTAINER_ADMIN_PASSWORD` | yes | Portainer CE admin password (user `admin`, at least 12 characters); becomes the Docker secret `portainer_admin_password`, used on Portainer's first start |

All values are environment secrets (none are variables, so nothing
installation-specific appears in public logs). GitLab uses the same names as CI/CD variables
(masked). `GRAFANA_ADMIN_PASSWORD`, `PORTAINER_ADMIN_PASSWORD` and
`DESKTOP_PASSWORD` are only checked for `apply`.

### In the repository

| File | Content |
|---|---|
| `config/infrastructure.yml` | Host, bridges, templates, OPNsense, runner, every LXC/VM incl. Ansible `groups` |
| `config/opnsense-config.xml` | Complete OPNsense configuration (imported from the config ISO) |
| `config/portainer-agent-stack.yml` | Docker Swarm stack: Portainer CE with an agent on every node; deployed by Ansible (role `portainer`) on the first swarm manager, UI on 9443 (HTTPS only) |
| `terraform/versions.tf` | State backend (PostgreSQL on the runner, `PG_CONN_STR`) and state encryption |
| `ansible/inventory/group_vars/all.yml` | Endpoints from the inventory, Grafana password (from env) |
| `ansible/roles/*/defaults/main.yml` | Pinned versions, ports, retention (`mimir_retention` 30d, `loki_retention` 168h) |

## Usage

### GitHub Actions

| Workflow | Trigger | Runner | Jobs |
|---|---|---|---|
| `CI` (`ci.yml`) | push to `main`, pull requests | GitHub-hosted | `go`, `lint`, `test` |
| `Deploy` (`deploy.yml`) | manual (`workflow_dispatch`) | self-hosted `proxmox-runner` | `deploy` |
| `Renew certificates` (`renew-certs.yml`) | weekly (Mondays, 03:17 UTC), manual | self-hosted `proxmox-runner` | `renew` (only the certificate tasks, no secrets; inventory of the last `apply`) |
| `Release` (`release.yml`) | tag `v*.*.*` | GitHub-hosted | `release` (pvelabctl archives for Linux/macOS/Windows + `SHA256SUMS`) |

- `plan` - shows the changes, nothing is modified.
- `apply` - plan + apply, Ansible, metric server registration.
- `destroy` - removes all OpenTofu-managed VMs/LXCs.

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

**Moving an existing Azure state (one time)**: for a lab that was deployed
with the former Azure Blob backend. Prerequisites: the runner is registered
for this repository, `pvelabctl pve state-db` ran on it, and environment
`production` has `STATE_PASSPHRASE` plus, temporarily, `ARM_ACCESS_KEY`
and `AZURE_STATE_ACCOUNT`. Then *Actions → Migrate state → Run workflow*
with `migrate`: it pulls the old state, refuses to overwrite a non-empty
PostgreSQL state and pushes it there encrypted. Afterwards a `plan` must
show only intended changes; then delete `.github/workflows/migrate-state.yml`
and the two Azure secrets.

- **Change the lab**: edit `config/infrastructure.yml`, open a PR, merge,
  run *Deploy → plan*, then *apply*.
- **Grafana**: `http://203.0.113.10:3000` (port forward); datasources
  `Mimir` and `Loki`, dashboards *Monitoring* (Proxmox, PromQL) and
  *Logging* are provisioned. Host metrics of every guest are in Mimir
  (`node_*`, label `instance`).
- **Desktop (debian-vm)**: XFCE with Firefox ESR via RDP on
  `203.0.113.10:3389` (port forward; e.g. *Windows App* on macOS,
  `mstsc` on Windows, Remmina on Linux), user `desktop` with
  `DESKTOP_PASSWORD` (TLS only). On first connect compare the certificate
  fingerprint with the one the Deploy log prints (task *Show the RDP
  certificate fingerprint*). An existing OPNsense gets the forward only by
  re-deploying it with `pvelabctl pve opnsense` (which renders
  `config/opnsense-config.xml` with the WAN values and the root password)
  or by adding the NAT and filter rule by hand - never import the
  repository file directly, it only contains placeholders.
  From there the LAN-only UIs (Portainer, Headlamp) open in Firefox.
- **Docker Swarm / Portainer**: Portainer CE on
  `https://10.10.10.118:9443` (LAN only, no port forward; e.g. from
  debian-vm), user `admin` with `PORTAINER_ADMIN_PASSWORD` (passed as
  Docker secret `portainer_admin_password`, Portainer creates the admin on
  its first start; changing the secret later does not change the admin).
  Acceptance: `docker node ls` shows both nodes *Ready*,
  `systemctl status ingress-sbox-ipforward` is *active (exited)* on both,
  Portainer shows the swarm with both agents.
- **Kubernetes / Headlamp**: Headlamp on `http://10.10.10.120:30080`
  (LAN only); log in with a token from the control plane, e.g. on the
  runner (`pct enter 10011` on the host, then as user `runner`):
  `ssh -i ~/.ssh/ansible_id_ed25519 debian@10.10.10.120 sudo kubectl -n headlamp create token headlamp`
  (service account bound to `cluster-admin`, token valid 1 hour; plain
  HTTP - only from trusted LAN clients).
  `kubectl` works on k8s-master-01 for `root` and `debian`. Acceptance:
  `kubectl get nodes` shows both nodes *Ready*, `kubectl -n kube-system get
  pods -l k8s-app=cilium` all *Running*. Pods use `10.244.0.0/16`,
  services `10.96.0.0/12` (no overlap with the lab networks).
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
  30 days and reload Vault, FreeRADIUS, UniFi, Postfix and Dovecot. Each
  guest exports the expiry (`homelab_cert_not_after_seconds`, hourly).
  Grafana (folder *Homelab*) mails `homelab@home.arpa`: *Lab certificate
  expires soon* below 21 days (or without any data), *Lab certificate
  metric missing* when a certificate guest has not reported for 3 hours.
  Other notification policies of Grafana are not changed.
- **Backups**: `pvelabctl pve backup-job` creates the vzdump job `pvelab`
  (*Datacenter → Backup*) from `backup` in `config/infrastructure.yml`:
  runner and Vault, daily, 7 daily and 4 weekly kept. Inside, the runner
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
  (submission, same login).
- **Teardown**: *Deploy → destroy*, then `pvelabctl pve teardown` removes
  runner, OPNsense, templates, the bridges it created (comment contains
  `[pvelab]`; others are kept), IaC user/role, config ISO and the metric
  server entry. Only guests whose VMID **and** name match the
  declaration (and VM templates named `templates.vm_name` on the node) are
  destroyed. The state database goes with the runner container: copy a
  dump from `/var/backups/tofu-state` first if you need it. The SSH key
  authorized by `pve ssh-key` is kept (remove it from
  `/root/.ssh/authorized_keys` on the host when it is no longer needed).
- **State recovery**: restore the latest dump from
  `/var/backups/tofu-state` (or the runner container from its vzdump) with
  `pg_restore`; the same `STATE_PASSPHRASE` decrypts it.

## Security

- Runtime secrets live only in the GitHub environment / GitLab CI
  variables.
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
  Deploy and Migrate state on `main` (environment `production` only
  allows `main`); CI for pull requests runs on GitHub-hosted runners.
  The runner itself is registered for the whole repository, so a changed
  workflow in a pull request could target it: keep *Require approval for
  all external contributors* (Settings → Actions) and never approve
  workflow runs of fork pull requests that touch `.github/`.
- The API token (`iac@pve!iac-token`) is privilege-separated with its own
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
  hash, the WAN addresses and a new WebGUI key are filled in at deploy
  time. The resulting config ISO on the host contains them;
  `pvelabctl pve opnsense-eject` deletes it after the import.
- Vault unseals itself from `/root/vault-init.json` on its container (one
  key share): convenient for a lab, but whoever gets root on vault-lxc or
  its backup (vzdump job `pvelab`) gets the CA keys - restrict access to
  the backup storage. Production setups use auto-unseal with an
  external KMS and do not keep the root token. CA private keys never
  leave Vault; server keys are written 0640 for the service group only.
- Downloads are pinned and checksum-verified (OpenTofu, tflint,
  golangci-lint, Go, GitHub runner); apt repositories use deb822 with a
  per-repository key; Grafana, Mimir, Loki, Alloy and Docker CE are
  pinned, Vault, Dovecot and FreeRADIUS from their vendor repositories;
  Postfix comes from Debian 13 unpinned, so it gets Debian security
  updates;
  the Portainer, UniFi and MongoDB images by version and digest; Kubernetes
  (pkgs.k8s.io), containerd, Helm (checksum verified), Cilium and Headlamp
  are pinned as well. Docker is installed
  from its apt repository, not with the `get.docker.com` script.
- The telemetry endpoints (gateway, Mimir, Loki) have no authentication;
  they are only reachable inside LAN/DMZ.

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

- OPNsense has to be imported manually in the console (`opnsense-importer`).
- Mimir and Loki run as single processes with filesystem storage - fine
  for the lab, not highly available.
- The Proxmox metric names come from the OpenTelemetry plugin of PVE 9.3
  (`proxmox_node_*`, `proxmox_vm_*`, `proxmox_storage_*`) and may change
  with later Proxmox releases.
- The runner generates a new Ansible SSH key. On the next apply OpenTofu
  replaces the containers; the VM only gets the new key through a
  cloud-init update, which does not remove the old key. Copy
  `~/.ssh/ansible_id_ed25519*` to a new runner to avoid both.
- After a host reboot OPNsense starts first (startup order 1), then the
  runner (2), then the OpenTofu guests.
- Existing GitLab runners created before `pvelabctl` have no Go; recreate
  them with `pvelabctl pve runner --ci gitlab`.
- Grafana is reachable from WAN on port 3000 over plain HTTP; use a strong
  `GRAFANA_ADMIN_PASSWORD`.
- RDP to debian-vm is reachable from WAN (port 3389, self-signed
  certificate) and only protected by `DESKTOP_PASSWORD`; the user
  `desktop` has no sudo and cannot log in via SSH, only group `tsusers`
  may log in, and OPNsense limits new connections to 10 per minute and
  source. Restrict the source of the rule "WAN RDP to LAN" to your own
  address where possible.
- Portainer (LAN only, self-signed certificate) controls Docker on the
  swarm nodes; use a strong `PORTAINER_ADMIN_PASSWORD`.
- The mail server delivers for `home.arpa` only and is not reachable from
  WAN: public mail needs a real domain, MX/SPF/DKIM records and a
  publicly trusted certificate (ACME).
- MongoDB (UniFi) needs a CPU with AVX. Changing the MongoDB passwords
  later needs a manual change in MongoDB as well.
- Headlamp (LAN only, plain HTTP) needs a short-lived service account
  token for every login; the token grants `cluster-admin`.

## Development

```bash
export YAMLLINT_CONFIG_FILE="$PWD/lint/yamllint.yml"  # yamllint + ansible-lint
export PATH="$(go -C go run ./cmd/pvelabctl tools install --dev | tr '\n' ':')$PATH"
(cd go && golangci-lint run ./... && go test -race ./...)
yamllint -s .
tofu fmt -check -recursive terraform
export TF_VAR_state_passphrase=not-a-secret-passphrase
tofu -chdir=terraform init -backend=false && tofu -chdir=terraform validate
(cd terraform && tflint --init && tflint && tofu test)
(cd ansible && ansible-lint)
```

| Path | Purpose |
|---|---|
| `go/` | `pvelabctl`: `cmd/pvelabctl`, `internal/{cli,config,guest,pve,sshx,tools}` with tests; `internal/guest` holds the helpers Ansible installs on the guests (`pvelabctl guest ...`) |
| `config/` | `infrastructure.yml`, `opnsense-config.xml`, `portainer-agent-stack.yml` |
| `terraform/` | `versions.tf`, `providers.tf`, `variables.tf`, `locals.tf`, `containers.tf`, `vms.tf`, `inventory.tf`, `outputs.tf`, `tests/` (mocked providers) |
| `ansible/` | `playbooks/site.yml`, `playbooks/renew-certs.yml`, `inventory/`, roles (`vault`, `pki_cert`, `pki_trust`, `freeradius`, `unifi`, `mail`, `mimir`, `loki`, `alloy_gateway`, `alloy_agent`, `grafana`, ...) |
| `.github/workflows/` | `ci.yml`, `deploy.yml`, `renew-certs.yml`, `release.yml`, `migrate-state.yml` (one-time) |
| `ci/gitlab-ci.yml` | GitLab CI fallback |
| `lint/yamllint.yml` | yamllint configuration (also used by ansible-lint) |

## License

[MIT](LICENSE). `ansible/roles/grafana/files/loki-dashboard.json` is based
on the Grafana community dashboard
[18042](https://grafana.com/grafana/dashboards/18042) and remains subject
to its author's terms.
