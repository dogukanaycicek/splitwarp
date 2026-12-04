package main

import (
	"errors"
	"log"
	"net"
)

// serveTransparent picks up TLS connections from apps that ignore the system proxy. The
// listed names resolve to this computer for them (see dns.go and resolver_*.go); the server name
// in the ClientHello says where each connection was meant to go. Nothing is decrypted: the
// bytes are passed on unchanged, so the app still verifies the real server's certificate.
func (p *Proxy) serveTransparent(logger *log.Logger) {
	l, err := net.Listen("tcp", transparentAddr)
	if err != nil {
		logger.Printf("port 443 unavailable (%v): apps that ignore the proxy setting are not covered", err)
		return
	}
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go p.handleTransparent(c)
	}
}

func (p *Proxy) handleTransparent(c net.Conn) {
	// On macOS the listener has to be on all addresses to get port 443 without root; only
	// serve this computer.
	if ra, ok := c.RemoteAddr().(*net.TCPAddr); !ok || !ra.IP.IsLoopback() {
		c.Close()
		return
	}
	first, isTLS, err := readFirst(c, c)
	if err != nil || !isTLS {
		c.Close()
		return
	}
	start, end, ok := findSNI(first[5:])
	if !ok {
		c.Close()
		return
	}
	host := normalizeHost(string(first[5+start : 5+end]))
	svc := p.match.match(host)
	if svc == nil {
		c.Close()
		return
	}
	p.router.route(c, c, host, "443", svc, first, isTLS)
}
