package cli

import (
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"strings"

	"github.com/benascode/proxmox-homelab-services/go/internal/sshx"
)

// PostgreSQL for the OpenTofu state on the runner container.
const (
	pgMajor = "19"
	// stateDB is the database of the OpenTofu pg backend; the backend
	// creates its schema ("homelab", see terraform/versions.tf) in it.
	stateDB = "tofu_state"
	// stateRole owns the database; the CI users act as this role.
	stateRole = "tofu"
	// pgdgFingerprint is the signing key of apt.postgresql.org.
	pgdgFingerprint = "B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8"
)

// pgdgKey is the apt.postgresql.org signing key, built in so that the
// runner does not trust a key it downloads itself.
//
//go:embed files/pgdg.asc
var pgdgKey []byte

// stateDBScript installs PostgreSQL from apt.postgresql.org (deb822,
// key only for this repository), keeps it on the Unix socket, creates the
// state database and a daily pg_dump. Idempotent.
const stateDBScript = `set -e
export DEBIAN_FRONTEND=noninteractive
apt-get install -y -q --no-install-recommends gpg >/dev/null
fp=$(gpg --show-keys --with-colons /etc/apt/keyrings/pgdg.asc | awk -F: '$1 == "fpr" {print $10; exit}')
[ "$fp" = "@FPR@" ] || { echo "unexpected PGDG key fingerprint $fp" >&2; exit 1; }
printf '%s\n' 'Types: deb' 'URIs: https://apt.postgresql.org/pub/repos/apt' 'Suites: trixie-pgdg' 'Components: main' 'Signed-By: /etc/apt/keyrings/pgdg.asc' > /etc/apt/sources.list.d/pgdg.sources
apt-get update -q >/dev/null
apt-get install -y -q --no-install-recommends postgresql-@PG@ >/dev/null

# The connection string and all tools below use the default port: the
# cluster must own it (Debian picks another one if 5432 is taken).
port=$(pg_conftool -s @PG@ main show port)
[ "$port" = 5432 ] || { echo "cluster @PG@/main uses port $port, expected 5432" >&2; exit 1; }
export PGCLUSTER=@PG@/main

# Unix socket only: the runner is the only client. Restart only if the
# running server still listens on TCP.
pg_conftool @PG@ main set listen_addresses ''
systemctl enable --now postgresql@@PG@-main >/dev/null
listen=$(runuser -u postgres -- psql -X -tAc 'SHOW listen_addresses')
if [ -n "$listen" ]; then
  systemctl restart postgresql@@PG@-main
fi

psql_su() { runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -tAq -c "$1"; }
[ "$(psql_su "SELECT 1 FROM pg_roles WHERE rolname = '@ROLE@'")" = 1 ] || psql_su "CREATE ROLE @ROLE@ NOLOGIN"
[ "$(psql_su "SELECT 1 FROM pg_database WHERE datname = '@DB@'")" = 1 ] || runuser -u postgres -- createdb -O @ROLE@ @DB@
psql_su "REVOKE ALL ON DATABASE @DB@ FROM PUBLIC"
# Every CI user logs in by peer authentication (OS user = role, no
# password) and acts as @ROLE@, so all objects belong to one role.
for u in runner gitlab-runner; do
  id "$u" >/dev/null 2>&1 || continue
  [ "$(psql_su "SELECT 1 FROM pg_roles WHERE rolname = '$u'")" = 1 ] || psql_su "CREATE ROLE \"$u\" LOGIN"
  psql_su "GRANT @ROLE@ TO \"$u\""
  psql_su "ALTER ROLE \"$u\" SET role = '@ROLE@'"
  # Check the login the CI jobs use (peer auth, role switch).
  who=$(runuser -u "$u" -- env -u PGCLUSTER psql -X -tA -h /var/run/postgresql -p 5432 -d @DB@ -c 'SELECT current_user || chr(32) || system_user')
  [ "$who" = "@ROLE@ peer:$u" ] || { echo "peer login as $u failed: $who" >&2; exit 1; }
  echo "state access for $u"
done

# Daily dump (the state is encrypted by OpenTofu), 14 days kept.
install -d -m 0700 -o postgres -g postgres /var/backups/tofu-state
cat > /etc/systemd/system/tofu-state-backup.service <<'UNIT'
[Unit]
Description=Dump the OpenTofu state database

[Service]
Type=oneshot
User=postgres
UMask=0077
Environment=PGCLUSTER=@PG@/main
ExecStart=/bin/sh -c 'pg_dump -Fc -f /var/backups/tofu-state/@DB@-$(date +%%F).dump @DB@ && find /var/backups/tofu-state -name "*.dump" -mtime +14 -delete'
UNIT
cat > /etc/systemd/system/tofu-state-backup.timer <<'UNIT'
[Unit]
Description=Daily dump of the OpenTofu state database

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now tofu-state-backup.timer >/dev/null
echo "PostgreSQL $(runuser -u postgres -- psql -X -tAc 'SHOW server_version') ready, database @DB@"
echo "dumps stay in this container: copy /var/backups/tofu-state off it (vzdump/NAS)"
`

func renderStateDBScript() string {
	return strings.NewReplacer("@PG@", pgMajor, "@DB@", stateDB, "@ROLE@", stateRole, "@FPR@", pgdgFingerprint).Replace(stateDBScript)
}

// StateConnString is PG_CONN_STR for the pg backend on the runner.
const StateConnString = "postgres:///" + stateDB + "?host=/var/run/postgresql&sslmode=disable"

func (a *app) runStateDB(ctx context.Context) error {
	s, err := a.session(ctx)
	if err != nil {
		return err
	}
	r := a.infra.Runner
	if g, err := s.api.FindGuest(ctx, r.VMID); err != nil {
		return err
	} else if g == nil {
		return fmt.Errorf("runner container %d does not exist - run \"pvelabctl pve runner\" first", r.VMID)
	}
	return a.ensureStateDB(ctx, s, r.VMID)
}

// ensureStateDB sets up PostgreSQL in the runner container.
func (a *app) ensureStateDB(ctx context.Context, s *session, vmid int) error {
	a.step("PostgreSQL %s for the OpenTofu state in container %d", pgMajor, vmid)
	c, err := s.SSH(ctx)
	if err != nil {
		return err
	}
	pct := "pct exec " + itoa(vmid) + " -- "
	if _, err := c.Run(ctx, pct+"bash -c "+sshx.Quote("set -e; install -d -m 0755 /etc/apt/keyrings; cat > /etc/apt/keyrings/pgdg.asc"),
		bytes.NewReader(pgdgKey), nil); err != nil {
		return fmt.Errorf("PGDG key: %w", err)
	}
	if _, err := c.Run(ctx, pct+"bash -s", strings.NewReader(renderStateDBScript()), &prefixWriter{w: a.out}); err != nil {
		return fmt.Errorf("state database: %w", err)
	}
	a.ok("state database ready; CI jobs use PG_CONN_STR=%s", StateConnString)
	return nil
}
