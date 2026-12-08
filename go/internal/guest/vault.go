// Package guest holds the helpers pvelabctl runs on the lab guests
// ("pvelabctl guest ..."): Vault unseal, snapshots and certificate
// issuing, certificate checks and metrics, the UniFi keystore. Ansible
// copies the binary to the guests; systemd units and roles call it.
package guest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// VaultInit is the part of the "vault operator init" output that the
// helpers use (single key share, see the vault role).
type VaultInit struct {
	UnsealKeysB64 []string `json:"unseal_keys_b64"`
	RootToken     string   `json:"root_token"`
}

// ReadVaultInit reads the init file; ok is false if it does not exist or
// is empty (Vault not initialised yet).
func ReadVaultInit(path string) (v VaultInit, ok bool, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) || err == nil && len(bytes.TrimSpace(data)) == 0 {
		return v, false, nil
	}
	if err != nil {
		return v, false, err
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return v, false, fmt.Errorf("%s: %w", path, err)
	}
	if len(v.UnsealKeysB64) == 0 || v.RootToken == "" {
		return v, false, fmt.Errorf("%s: unseal key or root token missing", path)
	}
	return v, true, nil
}

// Vault talks to the local (loopback, plain HTTP) listener of Vault.
type Vault struct {
	Addr   string // e.g. http://127.0.0.1:8210
	Token  string
	Client *http.Client
}

func (v *Vault) do(ctx context.Context, method, path string, body any, out io.Writer) error {
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case io.Reader:
		rd = b
	default:
		data, err := json.Marshal(b)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(v.Addr, "/")+path, rd)
	if err != nil {
		return err
	}
	if v.Token != "" {
		req.Header.Set("X-Vault-Token", v.Token)
	}
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c := v.Client
	if c == nil {
		c = &http.Client{
			Timeout: 5 * time.Minute,
			// Loopback only: a redirect would carry the token elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("vault %s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(string(msg)))
	}
	if out != nil {
		_, err = io.Copy(out, resp.Body)
	}
	return err
}

type sealStatus struct {
	Initialized bool `json:"initialized"`
	Sealed      bool `json:"sealed"`
}

func (v *Vault) sealStatus(ctx context.Context) (sealStatus, error) {
	var buf bytes.Buffer
	var st sealStatus
	if err := v.do(ctx, http.MethodGet, "/v1/sys/seal-status", nil, &buf); err != nil {
		return st, err
	}
	return st, json.Unmarshal(buf.Bytes(), &st)
}

// Unseal waits up to wait for Vault to answer and unseals it with key if
// it is sealed. An uninitialised Vault is left alone.
func (v *Vault) Unseal(ctx context.Context, key string, wait time.Duration) error {
	wctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	var st sealStatus
	var err error
	for {
		if st, err = v.sealStatus(wctx); err == nil {
			break
		}
		select {
		case <-wctx.Done():
			return fmt.Errorf("vault not reachable: %w", err)
		case <-time.After(time.Second):
		}
	}
	if !st.Initialized || !st.Sealed {
		return nil
	}
	// The key goes in the request body to the local API, never onto a
	// command line.
	if err := v.do(ctx, http.MethodPut, "/v1/sys/unseal", map[string]string{"key": key}, io.Discard); err != nil {
		return err
	}
	if st, err = v.sealStatus(ctx); err != nil {
		return err
	}
	if st.Sealed {
		return errors.New("vault is still sealed after the unseal request")
	}
	return nil
}

// Init initialises Vault with a single key share and writes unseal key
// and root token to file (0600, atomic) in the format of "vault operator
// init -format=json", which the other helpers and the restore procedure
// read. It refuses to run when file already holds data, so a second init
// can never overwrite the keys. The response goes to file.raw first
// (created before the request, synced): Vault is initialised once it
// answers, and these are its only keys. file.raw is removed only after
// file is written.
func (v *Vault) Init(ctx context.Context, file string) error {
	if _, ok, err := ReadVaultInit(file); err != nil || ok {
		if err == nil {
			err = fmt.Errorf("%s already holds init data", file)
		}
		return err
	}
	rawName := file + ".raw"
	raw, err := os.OpenFile(rawName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("%w (a left-over %s holds the keys of an earlier init)", err, rawName)
	}
	var buf bytes.Buffer
	err = v.do(ctx, http.MethodPut, "/v1/sys/init",
		map[string]int{"secret_shares": 1, "secret_threshold": 1}, io.MultiWriter(raw, &buf))
	if serr := raw.Sync(); err == nil {
		err = serr
	}
	if cerr := raw.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		if buf.Len() == 0 {
			_ = os.Remove(rawName)
		}
		return err
	}
	var resp struct {
		Keys       []string `json:"keys"`
		KeysBase64 []string `json:"keys_base64"`
		RootToken  string   `json:"root_token"`
	}
	if err := json.Unmarshal(buf.Bytes(), &resp); err != nil {
		return fmt.Errorf("%w (response kept in %s)", err, rawName)
	}
	if len(resp.KeysBase64) == 0 || resp.RootToken == "" {
		return fmt.Errorf("init response without unseal key or root token (kept in %s)", rawName)
	}
	out, err := json.MarshalIndent(map[string]any{
		"unseal_keys_b64":  resp.KeysBase64,
		"unseal_keys_hex":  resp.Keys,
		"unseal_shares":    1,
		"unseal_threshold": 1,
		"root_token":       resp.RootToken,
	}, "", "  ")
	if err != nil {
		return err
	}
	if err := WriteFileAtomic(file, append(out, '\n'), 0o600); err != nil {
		return fmt.Errorf("%w (keys kept in %s)", err, rawName)
	}
	return os.Remove(rawName)
}

// Issue requests a server certificate from role "server" of pki_int; the
// request body comes from in, the JSON response goes to out.
func (v *Vault) Issue(ctx context.Context, in io.Reader, out io.Writer) error {
	return v.do(ctx, http.MethodPost, "/v1/pki_int/issue/server", in, out)
}

// Snapshot saves a Raft snapshot as dir/vault-<date>.snap (0600, written
// atomically, checked for completeness) and deletes other snapshots older
// than keep (at least one day). It returns the path.
func (v *Vault) Snapshot(ctx context.Context, dir string, keep time.Duration, now time.Time) (string, error) {
	if keep < 24*time.Hour {
		return "", fmt.Errorf("keep %s: at least one day", keep)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, ".vault-*.snap")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := v.do(ctx, http.MethodGet, "/v1/sys/storage/raft/snapshot", nil, tmp); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	// Vault may fail while it streams after the success status: only a
	// complete archive replaces today's snapshot and allows pruning.
	if err := CheckSnapshot(tmp.Name()); err != nil {
		return "", err
	}
	name := filepath.Join(dir, "vault-"+now.Format("2006-01-02")+".snap")
	if err := os.Rename(tmp.Name(), name); err != nil {
		return "", err
	}
	return name, Prune(dir, "vault-*.snap", keep, now, name)
}

// maxSnapshotEntry bounds what CheckSnapshot decompresses per entry.
const maxSnapshotEntry = 64 << 30

// CheckSnapshot reads a Raft snapshot archive (gzip, tar) to the end and
// requires the sealed checksum file that Vault writes last, as the Vault
// API client does.
func CheckSnapshot(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("snapshot %s: %w", path, err)
	}
	tr := tar.NewReader(gz)
	sealed := false
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("snapshot %s: %w", path, err)
		}
		n, err := io.Copy(io.Discard, io.LimitReader(tr, maxSnapshotEntry))
		if err != nil {
			return fmt.Errorf("snapshot %s: %w", path, err)
		}
		if h.Name == "SHA256SUMS.sealed" && n > 0 {
			sealed = true
		}
	}
	if !sealed {
		return fmt.Errorf("snapshot %s is incomplete (no SHA256SUMS.sealed)", path)
	}
	return nil
}

// WaitPath waits until path exists or timeout passes.
func WaitPath(ctx context.Context, path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Stat(path); err == nil {
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not appear within %s", path, timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// Prune deletes the files matching pattern in dir whose modification time
// is older than keep, except the ones listed in except.
func Prune(dir, pattern string, keep time.Duration, now time.Time, except ...string) error {
	files, err := filepath.Glob(filepath.Join(dir, pattern))
	if err != nil {
		return err
	}
	sort.Strings(files)
	for _, f := range files {
		if slices.Contains(except, f) {
			continue
		}
		fi, err := os.Stat(f)
		if err != nil {
			return err
		}
		if now.Sub(fi.ModTime()) > keep {
			if err := os.Remove(f); err != nil {
				return err
			}
		}
	}
	return nil
}
