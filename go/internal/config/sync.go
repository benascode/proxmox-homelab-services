package config

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// The sync functions rewrite single values in place, line by line, so that
// comments, ordering and blank lines of the hand-written file survive (a
// YAML round trip would drop them).

// Values may be double-quoted, single-quoted or plain; the group before the
// value is kept, the group after it (comment) too.
const scalar = `("[^"]*"|'[^']*'|[^\s#"']+)`

var (
	lxcTemplateRe    = regexp.MustCompile(`^(\s*template:\s*)` + scalar + `(.*)$`)
	targetTemplateRe = regexp.MustCompile(`^(\s*target_template:\s*)(\d+)(.*)$`)
)

// Change describes one value written by a sync.
type Change struct {
	Field string
	Old   string
	New   string
}

// SyncLXCTemplate sets the template of every container that uses the same
// template family (prefix, e.g. debian-13-standard) to volid (such as
// local:vztmpl/debian-13-standard_13.6-1_amd64.tar.zst). Containers with
// other templates are left alone.
func (i *Infrastructure) SyncLXCTemplate(volid, prefix string) ([]Change, error) {
	if !strings.Contains(volid, ":vztmpl/"+prefix+"_") {
		return nil, fmt.Errorf("not a %s template volume ID: %q", prefix, volid)
	}
	family := func(old string) bool {
		return strings.Contains(strings.Trim(old, `"'`), ":vztmpl/"+prefix+"_")
	}
	return i.rewrite(lxcTemplateRe, strconv.Quote(volid), "template", family)
}

// SyncVMTemplate sets target_template of every VM.
func (i *Infrastructure) SyncVMTemplate(vmid int) ([]Change, error) {
	if vmid <= 0 {
		return nil, fmt.Errorf("invalid VMID %d", vmid)
	}
	return i.rewrite(targetTemplateRe, strconv.Itoa(vmid), "target_template", nil)
}

func (i *Infrastructure) rewrite(re *regexp.Regexp, value, field string, match func(old string) bool) ([]Change, error) {
	data := i.builtin
	if !i.Builtin() {
		var err error
		if data, err = os.ReadFile(i.path); err != nil {
			return nil, err
		}
	}
	lines := strings.Split(string(data), "\n")
	var changes []Change
	for n, line := range lines {
		m := re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		old := m[2]
		if old == value || strings.Trim(old, `"'`) == strings.Trim(value, `"`) || (match != nil && !match(old)) {
			continue
		}
		lines[n] = m[1] + value + m[3]
		changes = append(changes, Change{Field: field, Old: old, New: value})
	}
	if len(changes) == 0 {
		return nil, nil
	}
	if i.Builtin() {
		// Nothing to write back to: update the in-memory copy only.
		updated := []byte(strings.Join(lines, "\n"))
		reloaded, err := parse(updated, i.path)
		if err != nil {
			return nil, fmt.Errorf("declaration invalid after sync: %w", err)
		}
		reloaded.builtin = updated
		*i = *reloaded
		return changes, nil
	}
	info, err := os.Stat(i.path)
	if err != nil {
		return nil, err
	}
	// Validate before replacing the file; rename keeps it atomic.
	tmp := i.path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(lines, "\n")), info.Mode().Perm()); err != nil {
		return nil, err
	}
	reloaded, err := Load(tmp)
	if err != nil {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("file invalid after sync: %w", err)
	}
	if err := os.Rename(tmp, i.path); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	reloaded.path = i.path
	*i = *reloaded
	return changes, nil
}
