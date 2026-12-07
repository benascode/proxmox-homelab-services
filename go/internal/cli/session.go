package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/benascode/proxmox-homelab-services/go/internal/pve"
	"github.com/benascode/proxmox-homelab-services/go/internal/sshx"
)

// session holds the lazily opened connections to the Proxmox host.
type session struct {
	a      *app
	host   string
	node   string
	api    *pve.Client
	ssh    *sshx.Client
	sshErr error
}

// errNoHost: the host is a secret, not part of the declaration.
var errNoHost = errors.New("no Proxmox host: set PVE_HOST or pass --host")

// session opens (once) the API client with SSH fallback per --transport.
func (a *app) session(ctx context.Context) (*session, error) {
	if a.sess != nil {
		return a.sess, nil
	}
	infra, err := a.loadInfra()
	if err != nil {
		return nil, err
	}
	s := &session{a: a, host: a.opts.host}
	if s.host == "" {
		s.host = infra.Proxmox.Host
	}
	if s.host == "" {
		return nil, errNoHost
	}

	var primary, fallback pve.Transport
	switch a.opts.transport {
	case "api", "auto":
		https, err := a.loginAPI(ctx, s.host)
		switch {
		case err == nil:
			primary = https
		case a.opts.transport == "api":
			return nil, err
		default:
			a.warn("Proxmox API not usable (%v) - using pvesh over SSH", err)
		}
		if a.opts.transport == "auto" {
			fallback = &lazyPvesh{s: s}
		}
	case "ssh":
		primary = &lazyPvesh{s: s}
	default:
		return nil, fmt.Errorf("invalid --transport %q (auto, api, ssh)", a.opts.transport)
	}
	if primary == nil {
		primary, fallback = fallback, nil
	}
	s.api = pve.NewClient(primary, fallback, a.errOut)

	node, err := s.resolveNode(ctx, a.opts.node)
	if err != nil {
		return nil, err
	}
	s.node = node
	if s.ssh != nil { // opened by the fallback while resolving the node
		if err := s.checkSSHNode(ctx); err != nil {
			s.Close()
			return nil, err
		}
	}
	a.sess = s
	return s, nil
}

func (a *app) loginAPI(ctx context.Context, host string) (*pve.HTTPS, error) {
	fingerprint := a.opts.fingerprint
	if fingerprint == "" {
		// The root password must not go to an unverified peer: pin the
		// certificate after asking (trust on first use).
		fp, err := pve.ServerFingerprint(ctx, host)
		if err != nil {
			return nil, &pve.TransportError{Err: err}
		}
		if !a.confirm(fmt.Sprintf("API certificate of %s has SHA-256 fingerprint\n  %s\n(compare with Datacenter > Node > System > Certificates; pass it as --fingerprint or PVE_FINGERPRINT to skip this question). Trust it?", host, fp)) {
			return nil, &pve.TransportError{Err: fmt.Errorf("API certificate of %s not trusted", host), Permanent: true}
		}
		fingerprint = fp
	}
	https, err := pve.NewHTTPS(host, pve.HTTPSOptions{Fingerprint: fingerprint})
	if err != nil {
		return nil, err
	}
	password, err := a.secret("PVE_PASSWORD", "Password for "+a.opts.apiUser+" on "+host)
	if err != nil {
		return nil, &pve.TransportError{Err: err}
	}
	if err := https.Login(ctx, a.opts.apiUser, password); err != nil {
		return nil, err
	}
	return https, nil
}

// resolveNode returns the requested node (--node / PVE_NODE) or the only
// node of the host. The name is not declared in the repository: a
// reinstalled host may get another one.
func (s *session) resolveNode(ctx context.Context, requested string) (string, error) {
	nodes, err := s.api.Nodes(ctx)
	if err != nil {
		return "", err
	}
	if requested != "" { // --node: exactly this one
		if slices.Contains(nodes, requested) {
			return requested, nil
		}
		return "", fmt.Errorf("node %q not found (nodes: %s)", requested, strings.Join(nodes, ", "))
	}
	switch len(nodes) {
	case 0:
		return "", fmt.Errorf("the API lists no node - check the host address and the credentials")
	case 1:
		return nodes[0], nil
	}
	return "", fmt.Errorf("the host has several nodes (%s) - choose one with --node or PVE_NODE", strings.Join(nodes, ", "))
}

// SSH opens (once) the SSH connection to the host.
func (s *session) SSH(ctx context.Context) (*sshx.Client, error) {
	if s.ssh != nil || s.sshErr != nil {
		return s.ssh, s.sshErr
	}
	s.ssh, s.sshErr = s.a.dialSSH(ctx, s.host, false)
	if s.sshErr != nil {
		return nil, s.sshErr
	}
	// API calls target s.node; SSH steps must run on the same node. (The
	// node is unknown while it is resolved over the SSH fallback itself.)
	if s.node != "" {
		if err := s.checkSSHNode(ctx); err != nil {
			_ = s.ssh.Close()
			s.ssh, s.sshErr = nil, err
		}
	}
	return s.ssh, s.sshErr
}

func (s *session) checkSSHNode(ctx context.Context) error {
	out, err := s.ssh.Run(ctx, "hostname -s", nil, nil)
	if err != nil {
		return err
	}
	if h := strings.TrimSpace(string(out)); h != s.node {
		return fmt.Errorf("SSH host %s is node %q, but the API targets node %q", s.host, h, s.node)
	}
	return nil
}

func (a *app) dialSSH(ctx context.Context, host string, withPassword bool) (*sshx.Client, error) {
	home, _ := os.UserHomeDir()
	cfg := sshx.Config{
		Host:           host,
		User:           a.opts.sshUser,
		KeyFile:        a.opts.sshKey,
		KnownHostsFile: filepath.Join(home, ".ssh", "known_hosts"),
		ConfirmHostKey: func(h, fp string) bool {
			if a.opts.yes {
				a.warn("trusting new host key %s for %s", fp, h)
				return true
			}
			return a.confirm(fmt.Sprintf("Unknown host key %s for %s. Trust it?", fp, h))
		},
	}
	if withPassword {
		cfg.Password = func() (string, error) {
			return a.secret("PVE_SSH_PASSWORD", "SSH password for "+a.opts.sshUser+"@"+host)
		}
	}
	c, err := sshx.Dial(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("SSH to %s@%s: %w", a.opts.sshUser, host, err)
	}
	return c, nil
}

func (s *session) Close() {
	if s.ssh != nil {
		_ = s.ssh.Close()
	}
}

// lazyPvesh opens SSH only when the fallback is actually used.
type lazyPvesh struct {
	s *session
	p *pve.Pvesh
}

func (l *lazyPvesh) Name() string { return "pvesh over SSH" }

func (l *lazyPvesh) Do(ctx context.Context, method, path string, params url.Values, out any) error {
	if l.p == nil {
		c, err := l.s.SSH(ctx)
		if err != nil {
			return &pve.TransportError{Err: err}
		}
		l.p = pve.NewPvesh(c)
	}
	return l.p.Do(ctx, method, path, params, out)
}

// run executes a shell command on the host and streams its output.
func (s *session) run(ctx context.Context, cmd string) error {
	c, err := s.SSH(ctx)
	if err != nil {
		return err
	}
	_, err = c.Run(ctx, cmd, nil, &prefixWriter{w: s.a.out})
	return err
}

// output executes a shell command on the host and returns stdout.
func (s *session) output(ctx context.Context, cmd string) (string, error) {
	c, err := s.SSH(ctx)
	if err != nil {
		return "", err
	}
	out, err := c.Run(ctx, cmd, nil, nil)
	return strings.TrimSpace(string(out)), err
}

// prefixWriter indents streamed remote output line by line. stdout and
// stderr of a session are copied concurrently, hence the mutex.
type prefixWriter struct {
	mu  sync.Mutex
	w   io.Writer
	mid bool
}

func (p *prefixWriter) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	buf := make([]byte, 0, len(b)+16)
	for _, c := range b {
		if !p.mid {
			buf = append(buf, "      | "...)
			p.mid = true
		}
		buf = append(buf, c)
		if c == '\n' {
			p.mid = false
		}
	}
	if _, err := p.w.Write(buf); err != nil {
		return 0, err
	}
	return len(b), nil
}
