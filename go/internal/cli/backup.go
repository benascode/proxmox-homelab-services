package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/benascode/proxmox-homelab-services/go/internal/pve"
)

// backupJobID names the vzdump job of the lab (Datacenter -> Backup).
const backupJobID = "pvelab"

func (a *app) runBackupJob(ctx context.Context) error {
	infra, err := a.loadInfra()
	if err != nil {
		return err
	}
	b := infra.Backup
	if b.Storage == "" {
		return errors.New("backup.storage is not set in the declaration")
	}
	s, err := a.session(ctx)
	if err != nil {
		return err
	}
	a.step("vzdump job %q to storage %s", backupJobID, b.Storage)
	ok, err := s.api.StorageHasContent(ctx, b.Storage, "backup")
	if err != nil {
		return fmt.Errorf("storage %s: %w", b.Storage, err)
	}
	if !ok {
		return fmt.Errorf("storage %s does not allow backups (content \"backup\")", b.Storage)
	}
	// Guests created later (e.g. Vault by the first apply) are picked up
	// by the job as soon as they exist.
	guests, err := s.api.Guests(ctx)
	if err != nil {
		return err
	}
	have := map[int]bool{}
	for _, g := range guests {
		have[g.VMID] = true
	}
	for _, id := range b.VMIDs {
		if !have[id] {
			a.warn("guest %d does not exist yet - backed up once it does", id)
		}
	}
	created, err := s.api.EnsureBackupJob(ctx, pve.BackupJob{
		ID:         backupJobID,
		Storage:    b.Storage,
		Schedule:   b.Schedule,
		VMIDs:      b.VMIDs,
		KeepDaily:  b.KeepDaily,
		KeepWeekly: b.KeepWeekly,
		Comment:    bridgeMarker + " state database and Vault",
	}, bridgeMarker)
	if err != nil {
		return err
	}
	verb := "updated"
	if created {
		verb = "created"
	}
	a.ok("job %s %s: %s at %s, keep %d daily / %d weekly", backupJobID, verb, joinIDs(b.VMIDs), b.Schedule, b.KeepDaily, b.KeepWeekly)
	a.info("the backups contain the Vault unseal key and root token - restrict access to storage %s", b.Storage)
	if b.Storage == "local" {
		a.warn("storage local is on this host: use a NAS share or Proxmox Backup Server for real protection")
	}
	return nil
}

func joinIDs(ids []int) string {
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = itoa(id)
	}
	return strings.Join(s, ",")
}
