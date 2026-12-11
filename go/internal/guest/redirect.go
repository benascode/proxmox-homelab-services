package guest

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Redirect answers plain HTTP with a redirect to the HTTPS port of the
// web UI on the same host, so a browser only needs the DNS name.
type Redirect struct {
	Listen string   // e.g. ":80"
	Port   int      // HTTPS port of the UI; 443 is left out of the URL
	Names  []string // host names and addresses the UI answers to; the first is the default
}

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
	srv := &http.Server{
		Addr: r.Listen,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			// Target only uses hosts from Names; the path cannot change the host.
			http.Redirect(w, req, r.Target(req.Host, req.URL.RequestURI()), http.StatusMovedPermanently) //nolint:gosec // G710: host is allow-listed
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(sctx)
	}
}
