package pve

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// IaCPrivileges are what the API token is used for: OpenTofu (bpg/proxmox)
// creates LXCs and clones the cloud-init VM template, reads guest IPs via
// the guest agent; "pvelabctl metrics register" manages the metric server
// (Sys.Modify). No user, pool, console, migration or guest-exec rights.
var IaCPrivileges = []string{
	"Datastore.AllocateSpace", "Datastore.Audit",
	"SDN.Audit", "SDN.Use",
	"Sys.Audit", "Sys.Modify",
	"VM.Allocate", "VM.Audit", "VM.Clone",
	"VM.Config.CDROM", "VM.Config.CPU", "VM.Config.Cloudinit", "VM.Config.Disk",
	"VM.Config.HWType", "VM.Config.Memory", "VM.Config.Network", "VM.Config.Options",
	"VM.GuestAgent.Audit", "VM.PowerMgmt",
}

// Token is a freshly created API token.
type Token struct {
	ID     string `json:"full-tokenid"`
	Secret string `json:"value"`
}

// EnsureRole creates or updates a role with the given privileges.
func (c *Client) EnsureRole(ctx context.Context, role string, privs []string) error {
	p := strings.Join(privs, ",")
	err := c.Put(ctx, "/access/roles/"+role, url.Values{"privs": {p}})
	if err == nil {
		return nil
	}
	if !NotFound(err) {
		return err
	}
	return c.Post(ctx, "/access/roles", url.Values{"roleid": {role}, "privs": {p}}, nil)
}

// EnsureUserWithToken creates the user if needed and makes sure the API
// token exists. The token is privilege-separated and gets role on / as its
// own ACL, so it never has more than the role - whatever else the user may
// be granted. An existing token is kept (its secret stays valid in CI)
// unless rotate is set; the returned Token is empty when it was kept.
func (c *Client) EnsureUserWithToken(ctx context.Context, user, role, tokenName string, rotate bool) (Token, error) {
	var u struct {
		Enable *int  `json:"enable"`
		Expire int64 `json:"expire"`
	}
	err := c.Get(ctx, "/access/users/"+user, nil, &u)
	switch {
	case NotFound(err):
		if err := c.Post(ctx, "/access/users", url.Values{"userid": {user}}, nil); err != nil {
			return Token{}, err
		}
	case err != nil:
		return Token{}, err
	case u.Enable != nil && *u.Enable == 0:
		return Token{}, fmt.Errorf("user %s is disabled - enable it first", user)
	case expired(u.Expire):
		return Token{}, fmt.Errorf("user %s has expired - extend it first", user)
	}
	// A separated token has the intersection of the user's and its own ACLs.
	if err := c.Put(ctx, "/access/acl", url.Values{"path": {"/"}, "users": {user}, "roles": {role}}); err != nil {
		return Token{}, err
	}
	tok, err := c.ensureToken(ctx, user, tokenName, rotate)
	if err != nil {
		return Token{}, err
	}
	tokenID := user + "!" + tokenName
	if err := c.Put(ctx, "/access/acl", url.Values{"path": {"/"}, "tokens": {tokenID}, "roles": {role}}); err != nil {
		return Token{}, err
	}
	return tok, nil
}

// TokenLifetime is the validity of a new or regenerated API token: it is
// renewed with "pvelabctl pve user --rotate" (then the deploy secret).
const TokenLifetime = 365 * 24 * time.Hour

func tokenParams(extra url.Values) url.Values {
	v := url.Values{"expire": {strconv.FormatInt(time.Now().Add(TokenLifetime).Unix(), 10)}}
	for k, x := range extra {
		v[k] = x
	}
	return v
}

func (c *Client) ensureToken(ctx context.Context, user, tokenName string, rotate bool) (Token, error) {
	path := "/access/users/" + user + "/token/" + tokenName
	var info struct {
		Privsep int   `json:"privsep"`
		Expire  int64 `json:"expire"`
	}
	err := c.Get(ctx, path, nil, &info)
	switch {
	case NotFound(err):
		var tok Token
		return tok, c.Post(ctx, path, tokenParams(url.Values{"privsep": {"1"}}), &tok)
	case err != nil:
		return Token{}, err
	case info.Privsep == 0:
		// Created by an older pvelabctl: replace it with a separated token.
		if err := c.Delete(ctx, path, nil); err != nil {
			return Token{}, err
		}
		var tok Token
		return tok, c.Post(ctx, path, tokenParams(url.Values{"privsep": {"1"}}), &tok)
	case !rotate && expired(info.Expire):
		return Token{}, fmt.Errorf("token %s!%s has expired - run \"pve user --rotate\"", user, tokenName)
	case !rotate:
		return Token{}, nil
	}
	// Regenerate in place: settings stay, no window without a token.
	var tok Token
	err = c.Do(ctx, "PUT", path, tokenParams(url.Values{"regenerate": {"1"}}), &tok)
	if err == nil || !unsupportedParam(err, "regenerate") {
		return tok, err
	}
	// Older Proxmox VE without "regenerate": delete and create.
	if err := c.Delete(ctx, path, nil); err != nil {
		return Token{}, err
	}
	return tok, c.Post(ctx, path, tokenParams(url.Values{"privsep": {"1"}}), &tok)
}

func expired(epoch int64) bool { return epoch > 0 && epoch < time.Now().Unix() }

func unsupportedParam(err error, param string) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == 400 && strings.Contains(apiErr.Message, param)
}

// DeleteUser removes a user; missing users are ignored (false).
func (c *Client) DeleteUser(ctx context.Context, user string) (bool, error) {
	err := c.Delete(ctx, "/access/users/"+user, nil)
	if NotFound(err) {
		return false, nil
	}
	return err == nil, err
}

// DeleteRole removes a role; missing roles are ignored (false).
func (c *Client) DeleteRole(ctx context.Context, role string) (bool, error) {
	err := c.Delete(ctx, "/access/roles/"+role, nil)
	if NotFound(err) {
		return false, nil
	}
	return err == nil, err
}

// MetricServer is the OpenTelemetry metric server definition.
type MetricServer struct {
	ID       string
	Server   string
	Port     int
	Protocol string // http | https
	Path     string
}

// metricServerType returns the type of metric server entry id, or "" if
// there is none. (DELETE/GET on a missing entry fail with odd messages
// such as "cannot lookup undefined type!", so the list is checked.)
func (c *Client) metricServerType(ctx context.Context, id string) (string, error) {
	var list []struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	}
	if err := c.Get(ctx, "/cluster/metrics/server", nil, &list); err != nil {
		return "", err
	}
	for _, m := range list {
		if m.ID == id {
			return m.Type, nil
		}
	}
	return "", nil
}

// RegisterOTelMetricServer creates or updates the metric server entry ID
// as OpenTelemetry (OTLP/HTTP) target. An entry of another type with the
// same ID is replaced.
func (c *Client) RegisterOTelMetricServer(ctx context.Context, m MetricServer) error {
	typ, err := c.metricServerType(ctx, m.ID)
	if err != nil {
		return err
	}
	params := url.Values{
		"server":           {m.Server},
		"port":             {itoa(m.Port)},
		"otel-protocol":    {m.Protocol},
		"otel-path":        {m.Path},
		"otel-compression": {"gzip"},
		// HTTPS: the host trusts the lab root CA (pvelabctl pve harden).
		"otel-verify-ssl": {"1"},
	}
	path := "/cluster/metrics/server/" + m.ID
	switch typ {
	case "opentelemetry":
		return c.Put(ctx, path, params)
	case "":
	default:
		if err := c.Delete(ctx, path, nil); err != nil {
			return err
		}
	}
	params.Set("type", "opentelemetry")
	return c.Post(ctx, path, params, nil)
}

// DeleteMetricServer removes a metric server entry; missing is ignored.
func (c *Client) DeleteMetricServer(ctx context.Context, id string) (bool, error) {
	typ, err := c.metricServerType(ctx, id)
	if err != nil || typ == "" {
		return false, err
	}
	return true, c.Delete(ctx, "/cluster/metrics/server/"+id, nil)
}
