package opnsense

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"crypto/x509"
)

// fakeUnbound keeps host overrides like the Unbound settings API.
type fakeUnbound struct {
	mu           sync.Mutex
	rows         map[string]map[string]string
	next         int
	reconfigures int
	served       map[string]string // FQDN -> address, set on reconfigure
}

func (f *fakeUnbound) apply() {
	f.served = map[string]string{}
	for _, r := range f.rows {
		f.served[r["hostname"]+"."+r["domain"]] = r["server"]
	}
}

func (f *fakeUnbound) lookup(_ context.Context, name string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a, ok := f.served[name]; ok {
		return []string{a}, nil
	}
	return nil, errNotFound
}

func (f *fakeUnbound) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if k, s, ok := r.BasicAuth(); !ok || k != testKey || s != testSecret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var body map[string]map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		p := r.URL.Path
		switch {
		case p == "/api/unbound/settings/search_host_override":
			rows := []map[string]any{}
			for _, row := range f.rows {
				m := map[string]any{}
				for k, v := range row {
					m[k] = v
				}
				if row["hostname"] == "withalias" {
					m["_children"] = []map[string]string{{"hostname": "byhand", "domain": "home.arpa"}}
				}
				rows = append(rows, m)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"rows": rows})
		case p == "/api/unbound/settings/add_host_override":
			f.next++
			id := fmt.Sprintf("u%d", f.next)
			row := body["host"]
			row["uuid"] = id
			f.rows[id] = row
			_, _ = w.Write([]byte(`{"result":"saved","uuid":"` + id + `"}`))
		case strings.HasPrefix(p, "/api/unbound/settings/set_host_override/"):
			id := strings.TrimPrefix(p, "/api/unbound/settings/set_host_override/")
			row := body["host"]
			row["uuid"] = id
			f.rows[id] = row
			_, _ = w.Write([]byte(`{"result":"saved"}`))
		case strings.HasPrefix(p, "/api/unbound/settings/del_host_override/"):
			delete(f.rows, strings.TrimPrefix(p, "/api/unbound/settings/del_host_override/"))
			_, _ = w.Write([]byte(`{"result":"deleted"}`))
		case p == "/api/unbound/service/reconfigure":
			f.reconfigures++
			f.apply()
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		default:
			http.NotFound(w, r)
		}
	})
}

func TestSyncHostOverrides(t *testing.T) {
	guiKey, _ := DeriveWebGUIKey(testSecret)
	initial := certFor(t, guiKey, nil, nil, false, "opnsense.home.arpa")
	f := &fakeUnbound{rows: map[string]map[string]string{
		// by hand: kept, and its name is skipped
		"m1": {"uuid": "m1", "enabled": "1", "hostname": "nas", "domain": "home.arpa", "rr": "A", "server": "10.10.10.5", "addptr": "1", "description": "NAS"},
		// managed but no longer declared: deleted
		"old": {"uuid": "old", "enabled": "1", "hostname": "gone", "domain": "home.arpa", "rr": "A", "server": "10.10.10.9", "addptr": "1", "description": ManagedDescription},
		// managed with a wrong address: updated
		"g": {"uuid": "g", "enabled": "1", "hostname": "grafana", "domain": "home.arpa", "rr": "A (IPv4 address)", "server": "10.10.20.1", "addptr": "0", "description": ManagedDescription},
		// managed, no longer declared, but with an alias: kept
		"wa": {"uuid": "wa", "enabled": "1", "hostname": "withalias", "domain": "home.arpa", "rr": "A", "server": "10.10.10.8", "addptr": "1", "description": ManagedDescription},
	}}
	f.apply()
	srv := startTLS(t, f.handler(), []*x509.Certificate{initial}, guiKey)
	c, err := NewClient(srv.URL, testKey, testSecret, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.lookup = f.lookup
	recs := []HostRecord{
		{Hostname: "grafana-lxc", Domain: "home.arpa", Address: "10.10.20.150", PTR: true},
		{Hostname: "grafana", Domain: "home.arpa", Address: "10.10.20.150"},
		{Hostname: "nas", Domain: "home.arpa", Address: "10.10.10.6"},
		// collides with an alias made by hand: never created
		{Hostname: "byhand", Domain: "home.arpa", Address: "10.10.10.7"},
	}
	diff, err := c.DiffHostOverrides(t.Context(), recs)
	if err != nil || len(f.rows) != 4 || f.reconfigures != 0 {
		t.Fatalf("diff changed something: %v %v", err, f.rows)
	}
	res, err := c.SyncHostOverrides(t.Context(), recs)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(diff) != fmt.Sprint(res) {
		t.Errorf("diff %v != sync %v", diff, res)
	}
	if fmt.Sprint(res.Added, res.Updated, res.Deleted, res.Skipped) !=
		"[grafana-lxc.home.arpa] [grafana.home.arpa] [gone.home.arpa] [nas.home.arpa byhand.home.arpa withalias.home.arpa (has aliases)]" {
		t.Errorf("result %+v", res)
	}
	if f.reconfigures != 1 || f.rows["m1"]["server"] != "10.10.10.5" || f.rows["g"]["server"] != "10.10.20.150" {
		t.Errorf("state %v (reconfigures %d)", f.rows, f.reconfigures)
	}
	// Second run: nothing to do, no reconfigure.
	res, err = c.SyncHostOverrides(t.Context(), recs)
	if err != nil || res.Changed() || f.reconfigures != 1 {
		t.Errorf("second run: %v %+v %d", err, res, f.reconfigures)
	}
	// A pending marker (reconfigure did not finish): reconfigured once.
	c.PendingFile = filepath.Join(t.TempDir(), "pending")
	if err := os.WriteFile(c.PendingFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err = c.SyncHostOverrides(t.Context(), recs)
	if _, statErr := os.Stat(c.PendingFile); err != nil || !res.Stale || f.reconfigures != 2 || statErr == nil {
		t.Fatalf("pending run: %v %+v %d", err, res, f.reconfigures)
	}
	// Saved but not served (failed reconfigure earlier): reconfigured.
	f.mu.Lock()
	delete(f.served, "grafana.home.arpa")
	f.mu.Unlock()
	res, err = c.SyncHostOverrides(t.Context(), recs)
	if err != nil || !res.Stale || f.reconfigures != 3 {
		t.Errorf("stale run: %v %+v %d", err, res, f.reconfigures)
	}
	if err := ValidateHostRecords(append(recs, recs[0])); err == nil {
		t.Error("duplicate accepted")
	}
}
