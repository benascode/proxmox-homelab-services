package opnsense

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ManagedDescription marks the Unbound host overrides this package owns;
// overrides with another description are never changed or deleted.
const ManagedDescription = "pvelab (managed)"

var dnsLabelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidLabel reports whether s is one lower-case DNS label (RFC 1123).
func ValidLabel(s string) bool { return dnsLabelRE.MatchString(s) }

// HostRecord is one A record of Unbound (host override). PTR adds the
// reverse record; only one name per address should have it.
type HostRecord struct {
	Hostname string
	Domain   string
	Address  string
	PTR      bool
}

// FQDN returns hostname.domain.
func (r HostRecord) FQDN() string { return r.Hostname + "." + r.Domain }

func (r HostRecord) key() string { return strings.ToLower(r.FQDN()) }

func boolString(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// hostOverride is one row of /api/unbound/settings/search_host_override.
type hostOverride struct {
	UUID        string `json:"uuid"`
	Enabled     string `json:"enabled"`
	Hostname    string `json:"hostname"`
	Domain      string `json:"domain"`
	RR          string `json:"rr"`
	Server      string `json:"server"`
	AddPTR      string `json:"addptr"`
	Description string `json:"description"`
	// Aliases linked to the override; deleting it deletes them as well.
	// This package never creates aliases, so they are made by hand.
	Children []struct {
		Hostname string `json:"hostname"`
		Domain   string `json:"domain"`
	} `json:"_children"`
}

func (h hostOverride) key() string { return strings.ToLower(h.Hostname + "." + h.Domain) }

// matches reports whether the override already is exactly the record.
func (h hostOverride) matches(r HostRecord) bool {
	rr := strings.Fields(h.RR) // raw "A" or descriptive "A (IPv4 address)"
	return h.Enabled == "1" && len(rr) > 0 && rr[0] == "A" &&
		strings.EqualFold(h.Hostname, r.Hostname) && strings.EqualFold(h.Domain, r.Domain) &&
		h.Server == r.Address && h.AddPTR == boolString(r.PTR)
}

// SyncResult lists what SyncHostOverrides changed.
type SyncResult struct {
	Added, Updated, Deleted []string
	// Skipped are records whose name already has an override that this
	// package does not own (created by hand), and managed overrides that
	// are no longer declared but carry aliases: both are left alone.
	Skipped []string
	// Stale is set when Unbound did not serve the saved overrides (an
	// earlier reconfigure failed); it is reconfigured then.
	Stale bool
	// Unverified lists names whose answer could not be checked.
	Unverified []string
}

// Changed reports whether Unbound was (or would be) reconfigured.
func (s SyncResult) Changed() bool {
	return len(s.Added)+len(s.Updated)+len(s.Deleted) > 0 || s.Stale
}

// ValidateHostRecords checks the records before anything is sent.
func ValidateHostRecords(records []HostRecord) error {
	seen := map[string]bool{}
	for _, r := range records {
		if !dnsLabelRE.MatchString(r.Hostname) {
			return fmt.Errorf("invalid host name %q", r.Hostname)
		}
		for _, l := range strings.Split(r.Domain, ".") {
			if !dnsLabelRE.MatchString(l) {
				return fmt.Errorf("invalid domain %q", r.Domain)
			}
		}
		a, err := netip.ParseAddr(r.Address)
		if err != nil || !a.Is4() {
			return fmt.Errorf("%s: invalid IPv4 address %q", r.FQDN(), r.Address)
		}
		if seen[r.key()] {
			return fmt.Errorf("duplicate name %s", r.FQDN())
		}
		seen[r.key()] = true
	}
	return nil
}

// SyncHostOverrides makes the managed host overrides of Unbound equal to
// records: missing ones are added, changed ones updated, managed ones no
// longer wanted deleted. Unbound is reconfigured only after a change.
func (c *Client) SyncHostOverrides(ctx context.Context, records []HostRecord) (SyncResult, error) {
	return c.syncHostOverrides(ctx, records, true)
}

// DiffHostOverrides reports what SyncHostOverrides would change.
func (c *Client) DiffHostOverrides(ctx context.Context, records []HostRecord) (SyncResult, error) {
	return c.syncHostOverrides(ctx, records, false)
}

func (c *Client) syncHostOverrides(ctx context.Context, records []HostRecord, apply bool) (SyncResult, error) {
	var res SyncResult
	if err := ValidateHostRecords(records); err != nil {
		return res, err
	}
	var found struct {
		Rows []hostOverride `json:"rows"`
	}
	search := map[string]any{"current": 1, "rowCount": -1, "searchPhrase": ""}
	if err := c.call(ctx, http.MethodPost, "/api/unbound/settings/search_host_override", search, &found); err != nil {
		return res, err
	}
	// Index everything before the first change: names of overrides made
	// by hand and of all aliases are foreign and never touched.
	managed := map[string]hostOverride{}
	foreign := map[string]bool{}
	var dups []hostOverride
	for _, h := range found.Rows {
		for _, ch := range h.Children {
			foreign[strings.ToLower(ch.Hostname+"."+ch.Domain)] = true
		}
		switch {
		case h.Description != ManagedDescription:
			foreign[h.key()] = true
		case managed[h.key()].UUID == "":
			managed[h.key()] = h
		default:
			dups = append(dups, h)
		}
	}
	// A pending marker means an earlier run saved changes but did not
	// finish the reconfigure (deletions cannot be seen in the answers).
	if c.PendingFile != "" {
		if _, err := os.Stat(c.PendingFile); err == nil {
			res.Stale = true
		}
	}
	mutate := func() error {
		if !apply || c.PendingFile == "" {
			return nil
		}
		return os.WriteFile(c.PendingFile, []byte("unbound reconfigure pending\n"), 0o600)
	}
	if apply && len(dups) > 0 {
		if err := mutate(); err != nil {
			return res, err
		}
	}
	for _, h := range dups {
		if len(h.Children) > 0 {
			res.Skipped = append(res.Skipped, h.key()+" (duplicate with aliases)")
			continue
		}
		if err := c.delHostOverride(ctx, h.UUID, apply); err != nil {
			return res, err
		}
		res.Deleted = append(res.Deleted, h.key())
	}

	want := map[string]bool{}
	for _, r := range records {
		want[r.key()] = true
		body := map[string]any{"host": map[string]string{
			"enabled": "1", "hostname": r.Hostname, "domain": r.Domain, "rr": "A",
			"server": r.Address, "addptr": boolString(r.PTR), "description": ManagedDescription,
		}}
		h, ok := managed[r.key()]
		switch {
		case ok && h.matches(r):
		case !apply && ok:
			res.Updated = append(res.Updated, r.FQDN())
		case !apply && !foreign[r.key()]:
			res.Added = append(res.Added, r.FQDN())
		case ok:
			if err := mutate(); err != nil {
				return res, err
			}
			var sr saveResult
			path := "/api/unbound/settings/set_host_override/" + h.UUID
			if err := c.call(ctx, http.MethodPost, path, body, &sr); err != nil {
				return res, err
			}
			if err := sr.err(path); err != nil {
				return res, err
			}
			res.Updated = append(res.Updated, r.FQDN())
		case foreign[r.key()]:
			res.Skipped = append(res.Skipped, r.FQDN())
		default:
			if err := mutate(); err != nil {
				return res, err
			}
			var sr saveResult
			path := "/api/unbound/settings/add_host_override"
			if err := c.call(ctx, http.MethodPost, path, body, &sr); err != nil {
				return res, err
			}
			if err := sr.err(path); err != nil {
				return res, err
			}
			res.Added = append(res.Added, r.FQDN())
		}
	}
	stale := make([]string, 0, len(managed))
	for k := range managed {
		if !want[k] {
			stale = append(stale, k)
		}
	}
	sort.Strings(stale)
	for _, k := range stale {
		if len(managed[k].Children) > 0 {
			// Deleting would remove the aliases (maybe made by hand) too.
			res.Skipped = append(res.Skipped, k+" (has aliases)")
			continue
		}
		if err := mutate(); err != nil {
			return res, err
		}
		if err := c.delHostOverride(ctx, managed[k].UUID, apply); err != nil {
			return res, err
		}
		res.Deleted = append(res.Deleted, k)
	}
	if !res.Changed() {
		// Saved but maybe never applied (marker lost): compare answers.
		res.Stale, res.Unverified = c.servedDiffers(ctx, records, foreign)
	}
	if !apply || !res.Changed() {
		return res, nil
	}
	var st struct {
		Status string `json:"status"`
	}
	if err := c.call(ctx, http.MethodPost, "/api/unbound/service/reconfigure", map[string]any{}, &st); err != nil {
		return res, err
	}
	if !strings.EqualFold(st.Status, "ok") {
		return res, fmt.Errorf("unbound reconfigure: status %q", st.Status)
	}
	if c.PendingFile != "" {
		if err := os.Remove(c.PendingFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			return res, err
		}
	}
	return res, nil
}

func (c *Client) delHostOverride(ctx context.Context, uuid string, apply bool) error {
	if !apply {
		return nil
	}
	var r struct {
		Result string `json:"result"`
	}
	path := "/api/unbound/settings/del_host_override/" + uuid
	if err := c.call(ctx, http.MethodPost, path, map[string]any{}, &r); err != nil {
		return err
	}
	if r.Result != "deleted" {
		return &apiError{path, fmt.Sprintf("result %q", r.Result)}
	}
	return nil
}

// errNotFound marks a name Unbound does not know.
var errNotFound = errors.New("not found")

// servedDiffers asks Unbound on the firewall for every record (not the
// skipped ones) and reports whether one is missing or has another address.
// Lookup errors other than "not found" are returned as unverified.
func (c *Client) servedDiffers(ctx context.Context, records []HostRecord, skip map[string]bool) (bool, []string) {
	lookup := c.lookup
	if lookup == nil {
		lookup = c.lookupUnbound
	}
	var unverified []string
	for _, r := range records {
		if skip[r.key()] {
			continue
		}
		addrs, err := lookup(ctx, r.FQDN())
		if errors.Is(err, errNotFound) {
			return true, unverified
		}
		if err != nil {
			unverified = append(unverified, r.FQDN())
			continue
		}
		// Exactly the declared address (no extra records, e.g. ones
		// Unbound registers for the firewall itself).
		if len(addrs) != 1 || addrs[0] != r.Address {
			return true, unverified
		}
	}
	return false, unverified
}

// lookupUnbound resolves name with Unbound on the firewall (port 53 of
// the API host).
func (c *Client) lookupUnbound(ctx context.Context, name string) ([]string, error) {
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return nil, err
	}
	server := net.JoinHostPort(u.Hostname(), "53")
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, server)
	}}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := r.LookupHost(ctx, name)
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return nil, errNotFound
	}
	return addrs, err
}
