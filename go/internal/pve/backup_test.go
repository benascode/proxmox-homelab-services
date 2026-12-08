package pve

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"testing"
)

// recorder answers GET /cluster/backup with jobs and records the writes.
type recorder struct {
	jobs  []string // IDs of jobs with the marker in their comment
	other []string // IDs of jobs without it
	calls []string
	last  url.Values
}

func (r *recorder) Name() string { return "rec" }
func (r *recorder) Do(_ context.Context, method, path string, params url.Values, out any) error {
	r.calls = append(r.calls, method+" "+path)
	r.last = params
	if method == "GET" && path == "/cluster/backup" && out != nil {
		var list []map[string]string
		for _, id := range r.jobs {
			list = append(list, map[string]string{"id": id, "comment": "[pvelab] x"})
		}
		for _, id := range r.other {
			list = append(list, map[string]string{"id": id, "comment": "manual"})
		}
		b, _ := json.Marshal(list)
		return json.Unmarshal(b, out)
	}
	return nil
}

var testJob = BackupJob{ID: "pvelab", Storage: "nas", Schedule: "02:30", VMIDs: []int{10011, 10160}, KeepDaily: 7, KeepWeekly: 4, Comment: "[pvelab]"}

func TestEnsureBackupJobCreates(t *testing.T) {
	r := &recorder{}
	created, err := NewClient(r, nil, nil).EnsureBackupJob(context.Background(), testJob, "[pvelab]")
	if err != nil || !created {
		t.Fatalf("created=%v err=%v", created, err)
	}
	if want := []string{"GET /cluster/backup", "POST /cluster/backup"}; !reflect.DeepEqual(r.calls, want) {
		t.Fatalf("calls %v, want %v", r.calls, want)
	}
	for k, v := range map[string]string{"id": "pvelab", "vmid": "10011,10160", "storage": "nas", "schedule": "02:30", "prune-backups": "keep-daily=7,keep-weekly=4", "mode": "snapshot", "enabled": "1"} {
		if got := r.last.Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
}

func TestEnsureBackupJobUpdates(t *testing.T) {
	r := &recorder{jobs: []string{"pvelab"}, other: []string{"other"}}
	created, err := NewClient(r, nil, nil).EnsureBackupJob(context.Background(), testJob, "[pvelab]")
	if err != nil || created {
		t.Fatalf("created=%v err=%v", created, err)
	}
	if want := []string{"GET /cluster/backup", "PUT /cluster/backup/pvelab"}; !reflect.DeepEqual(r.calls, want) {
		t.Fatalf("calls %v, want %v", r.calls, want)
	}
	if r.last.Has("id") {
		t.Error("update must not send id")
	}
}

func TestDeleteBackupJob(t *testing.T) {
	r := &recorder{}
	if done, err := NewClient(r, nil, nil).DeleteBackupJob(context.Background(), "pvelab", "[pvelab]"); err != nil || done {
		t.Fatalf("missing job: done=%v err=%v", done, err)
	}
	r = &recorder{jobs: []string{"pvelab"}}
	if done, err := NewClient(r, nil, nil).DeleteBackupJob(context.Background(), "pvelab", "[pvelab]"); err != nil || !done {
		t.Fatalf("existing job: done=%v err=%v", done, err)
	}
	if r.calls[len(r.calls)-1] != "DELETE /cluster/backup/pvelab" {
		t.Fatalf("calls %v", r.calls)
	}
}

func TestForeignBackupJobUntouched(t *testing.T) {
	r := &recorder{other: []string{"pvelab"}}
	c := NewClient(r, nil, nil)
	if _, err := c.EnsureBackupJob(context.Background(), testJob, "[pvelab]"); !errors.Is(err, ErrForeignBackupJob) {
		t.Fatalf("foreign job must not be updated: %v", err)
	}
	if _, err := c.DeleteBackupJob(context.Background(), "pvelab", "[pvelab]"); !errors.Is(err, ErrForeignBackupJob) {
		t.Fatalf("foreign job must not be deleted: %v", err)
	}
	for _, call := range r.calls {
		if call != "GET /cluster/backup" {
			t.Fatalf("unexpected write %s", call)
		}
	}
}
