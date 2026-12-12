package cli

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWaitForSeries(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		if r.URL.Path != "/prometheus/api/v1/query" || !strings.HasPrefix(q, "count(last_over_time(") {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		n := calls.Add(1)
		// proxmox_vm_uptime appears only on the second round.
		if strings.Contains(q, "proxmox_vm_uptime") && n < 3 {
			fmt.Fprint(w, `{"status":"success","data":{"result":[]}}`)
			return
		}
		fmt.Fprint(w, `{"status":"success","data":{"result":[{"value":[1,"4"]}]}}`)
	}))
	defer srv.Close()
	got := map[string]int{}
	err := waitForSeries(t.Context(), srv.Client(), srv.URL, proxmoxSeries, time.Second, 10*time.Millisecond, func(n string, c int) { got[n] = c })
	if err != nil || len(got) != 3 || got["proxmox_vm_uptime"] != 4 {
		t.Fatalf("got %v %v", got, err)
	}
}

func TestWaitForSeriesMissing(t *testing.T) {
	// proxmox_node_cpustat_cpu has data, proxmox_vm_uptime not (renamed).
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("query"), "proxmox_node_cpustat_cpu") {
			fmt.Fprint(w, `{"status":"success","data":{"result":[{"value":[0,"1"]}]}}`)
			return
		}
		fmt.Fprint(w, `{"status":"success","data":{"result":[]}}`)
	}))
	defer srv.Close()
	names := []string{"proxmox_node_cpustat_cpu", "proxmox_vm_uptime"}
	err := waitForSeries(t.Context(), srv.Client(), srv.URL, names, 50*time.Millisecond, 10*time.Millisecond, func(string, int) {})
	if err == nil || !strings.Contains(err.Error(), "proxmox_vm_uptime") || errors.Is(err, errNoProxmoxMetrics) {
		t.Fatalf("got %v", err)
	}
	// Nothing at all: Proxmox sends nothing (warning in the command).
	err = waitForSeries(t.Context(), srv.Client(), srv.URL, names[1:], 50*time.Millisecond, 10*time.Millisecond, func(string, int) {})
	if !errors.Is(err, errNoProxmoxMetrics) {
		t.Fatalf("got %v", err)
	}
}
