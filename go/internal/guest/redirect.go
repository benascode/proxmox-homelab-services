package guest

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Redirect answers plain HTTP, and optionally HTTPS on another port
// (443 for a browser that tries HTTPS first), with a redirect to the
// HTTPS port of the web UI on the same host, so a browser only needs the
// DNS name.
type Redirect struct {
	Listen    string   // e.g. ":80"
	TLSListen string   // e.g. ":443"; empty: no HTTPS listener
	CertFile  string   // certificate chain (PEM) for TLSListen
	KeyFile   string   // its private key (PEM)
	TLSMin    uint16   // minimum TLS version for TLSListen; 0: TLS 1.2
	Port      int      // HTTPS port of the UI; 443 is left out of the URL
	Names     []string // host names and addresses the UI answers to; the first is the default
	RootPath  string   // target of a request for "/" (a service without a start page); empty: "/"
}

// rootPathRE is a plain absolute path (no query, escapes or spaces).
var rootPathRE = regexp.MustCompile(`^/[A-Za-z0-9._/-]*$`)

// Target returns the redirect URL for a request to host (Host header)
// with requestURI. Unknown hosts go to the default name, so the redirect
// never points to a host chosen by the client.
func (r Redirect) Target(host, requestURI string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	target := r.Names[0]
	for _, n := range r.Names {
		if strings.EqualFold(n, host) {
			target = n
			break
		}
	}
	if strings.Contains(target, ":") { // IPv6 literal
		target = "[" + target + "]"
	}
	if r.Port != 443 {
		target += ":" + strconv.Itoa(r.Port)
	}
	if !strings.HasPrefix(requestURI, "/") {
		requestURI = "/"
	}
	if r.RootPath != "" {
		if path, query, _ := strings.Cut(requestURI, "?"); path == "/" {
			requestURI = r.RootPath
			if query != "" {
				requestURI += "?" + query
			}
		}
	}
	return "https://" + target + requestURI
}

// Serve runs the redirect server until ctx is done.
func (r Redirect) Serve(ctx context.Context) error {
	if len(r.Names) == 0 {
		return errors.New("redirect: at least one name is required")
	}
	if r.Port < 1 || r.Port > 65535 {
		return errors.New("redirect: invalid port")
	}
	if r.RootPath != "" && !rootPathRE.MatchString(r.RootPath) {
		return fmt.Errorf("redirect: invalid root path %q (want /path of letters, digits, ._-)", r.RootPath)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		// Target only uses hosts from Names; the path cannot change the host.
		http.Redirect(w, req, r.Target(req.Host, req.URL.RequestURI()), http.StatusMovedPermanently) //nolint:gosec // G710: host is allow-listed
	})
	newServer := func(addr string) *http.Server {
		return &http.Server{
			Addr:              addr,
			Handler:           handler,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    16 << 10,
		}
	}
	plain := newServer(r.Listen)
	servers := []*http.Server{plain}
	var secure *http.Server
	if r.TLSListen != "" {
		if _, port, err := net.SplitHostPort(r.TLSListen); err == nil && port == strconv.Itoa(r.Port) {
			return errors.New("redirect: --tls-listen uses the port of the UI")
		}
		// Loaded once: the service restarts on a new certificate.
		cert, err := tls.LoadX509KeyPair(r.CertFile, r.KeyFile)
		if err != nil {
			return fmt.Errorf("redirect: %w", err)
		}
		minVersion := r.TLSMin
		if minVersion == 0 {
			minVersion = tls.VersionTLS12
		}
		secure = newServer(r.TLSListen)
		secure.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: minVersion}
		servers = append(servers, secure)
	}
	errc := make(chan error, len(servers))
	go func() { errc <- plain.ListenAndServe() }()
	if secure != nil {
		go func() { errc <- secure.ListenAndServeTLS("", "") }()
	}
	shutdown := func() error {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var errs []error
		for _, s := range servers {
			errs = append(errs, s.Shutdown(sctx))
		}
		return errors.Join(errs...)
	}
	select {
	case err := <-errc:
		_ = shutdown()
		return err
	case <-ctx.Done():
		return shutdown()
	}
}
