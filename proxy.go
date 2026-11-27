package main

import (
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
)

var errNotRouted = errors.New("host is not routed by " + appName)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Proxy is a local HTTP proxy. It only serves hosts of enabled services and refuses
// everything else, so it cannot be used as a general-purpose tunnel.
type Proxy struct {
	match  matcher
	pac    []byte
	router *Router
	logger *log.Logger
	rp     *httputil.ReverseProxy
}

func newProxy(services []Service, router *Router, logger *log.Logger) *Proxy {
	m := newMatcher(services)
	p := &Proxy{match: m, pac: []byte(buildPAC(m)), router: router, logger: logger}
	p.rp = &httputil.ReverseProxy{
		// Keep the absolute URL as is and add no X-Forwarded-* headers.
		Rewrite: func(*httputil.ProxyRequest) {},
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			svc := p.match.match(req.URL.Hostname())
			if svc == nil {
				return nil, errNotRouted
			}
			return router.HTTPTransport(svc).RoundTrip(req)
		}),
		ErrorLog: logger,
	}
	return p
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		p.serveConnect(w, r)
	case r.URL.IsAbs():
		if p.match.match(r.URL.Hostname()) == nil {
			http.Error(w, errNotRouted.Error(), http.StatusForbidden)
			return
		}
		p.rp.ServeHTTP(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/proxy.pac":
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(p.pac)
	default:
		http.NotFound(w, r)
	}
}

func (p *Proxy) serveConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "bad CONNECT target", http.StatusBadRequest)
		return
	}
	svc := p.match.match(host)
	if svc == nil {
		http.Error(w, errNotRouted.Error(), http.StatusForbidden)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		conn.Close()
		return
	}
	p.router.Tunnel(conn, brw.Reader, normalizeHost(host), port, svc)
}
