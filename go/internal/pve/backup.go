package pve

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// ErrForeignBackupJob means a backup job with the requested ID exists but
// was not created by pvelabctl; it is left unchanged.
var ErrForeignBackupJob = errors.New("backup job not created by pvelabctl")

// BackupJob is a cluster-wide vzdump job (Datacenter -> Backup).
type BackupJob struct {
	ID         string
	Storage    string
	Schedule   string // systemd calendar event, e.g. "02:30"
	VMIDs      []int
	KeepDaily  int
	KeepWeekly int
	Comment    string
}

// params returns the job settings as API parameters (create and update).
func (j BackupJob) params() url.Values {
	ids := make([]string, len(j.VMIDs))
	for i, id := range j.VMIDs {
		ids[i] = strconv.Itoa(id)
	}
	return url.Values{
		"storage":        {j.Storage},
		"schedule":       {j.Schedule},
		"vmid":           {strings.Join(ids, ",")},
		"mode":           {"snapshot"},
		"compress":       {"zstd"},
		"prune-backups":  {"keep-daily=" + strconv.Itoa(j.KeepDaily) + ",keep-weekly=" + strconv.Itoa(j.KeepWeekly)},
		"notes-template": {"{{guestname}}"},
		"comment":        {j.Comment},
		"enabled":        {"1"},
	}
}

// ownBackupJob reports whether job id exists; an existing job must carry
// marker in its comment, otherwise it belongs to someone else and an
// error is returned (it is neither changed nor deleted).
func (c *Client) ownBackupJob(ctx context.Context, id, marker string) (bool, error) {
	var jobs []struct {
		ID      string `json:"id"`
		Comment string `json:"comment"`
	}
	if err := c.Get(ctx, "/cluster/backup", nil, &jobs); err != nil {
		return false, err
	}
	for _, j := range jobs {
		if j.ID == id {
			if !strings.Contains(j.Comment, marker) {
				return false, fmt.Errorf("%w: %s has no %s in its comment, left unchanged", ErrForeignBackupJob, id, marker)
			}
			return true, nil
		}
	}
	return false, nil
}

// EnsureBackupJob creates the job or updates it to the given settings;
// marker (part of j.Comment) identifies a job created by pvelabctl. It
// reports whether the job was created.
func (c *Client) EnsureBackupJob(ctx context.Context, j BackupJob, marker string) (bool, error) {
	if !strings.Contains(j.Comment, marker) {
		return false, fmt.Errorf("comment of backup job %s must contain %s", j.ID, marker)
	}
	exists, err := c.ownBackupJob(ctx, j.ID, marker)
	if err != nil {
		return false, err
	}
	params := j.params()
	if exists {
		return false, c.Put(ctx, "/cluster/backup/"+j.ID, params)
	}
	params.Set("id", j.ID)
	return true, c.Post(ctx, "/cluster/backup", params, nil)
}

// DeleteBackupJob removes a backup job created by pvelabctl (marker in its
// comment); missing is ignored. Existing backups stay on the storage.
func (c *Client) DeleteBackupJob(ctx context.Context, id, marker string) (bool, error) {
	exists, err := c.ownBackupJob(ctx, id, marker)
	if err != nil || !exists {
		return false, err
	}
	return true, c.Delete(ctx, "/cluster/backup/"+id, nil)
}
