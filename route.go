package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	directDialTimeout = 4 * time.Second
	firstReplyTimeout = 4 * time.Second
	connectTimeout    = 15 * time.Second
	// After a direct attempt fails, the host uses WARP for this long before trying direct again.
	warpVerdictTTL = 30 * time.Minute
	halfCloseGrace = 30 * time.Second
)

type Router struct {
	resolver *Resolver
	warp     *Warp
	logger   *log.Logger

	mu        sync.Mutex
	useWarp   map[string]time.Time // host -> until
	lastRoute map[string]string    // host -> how it was last reached (for logging changes only)

	directHTTP *http.Transport
	warpHTTP   *http.Transport
}

func newRouter(resolver *Resolver, warp *Warp, logger *log.Logger) *Router {
	rt := &Router{resolver: resolver, warp: warp, logger: logger, useWarp: map[string]time.Time{}, lastRoute: map[string]string{}}
	rt.directHTTP = &http.Transport{Proxy: nil, DialContext: rt.dialDirectAddr, IdleConnTimeout: time.Minute}
	rt.warpHTTP = &http.Transport{Proxy: nil, DialContext: warp.DialContext, IdleConnTimeout: time.Minute}
	return rt
}

func (rt *Router) warpPreferred(host string) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	until, ok := rt.useWarp[host]
	if ok && time.Now().After(until) {
		delete(rt.useWarp, host)
		return false
	}
	return ok
}

func (rt *Router) preferWarp(host string) {
	rt.mu.Lock()
	rt.useWarp[host] = time.Now().Add(warpVerdictTTL)
	rt.mu.Unlock()
}

// noteRoute logs how a host is reached, but only when that changes, to keep the log short.
func (rt *Router) noteRoute(host, how string) {
	rt.mu.Lock()
	prev := rt.lastRoute[host]
	rt.lastRoute[host] = how
	rt.mu.Unlock()
	if prev != how {
		rt.logger.Printf("%s: %s", host, how)
	}
}

func (rt *Router) dialDirect(ctx context.Context, host, port string) (net.Conn, error) {
	addrs, err := rt.resolver.LookupIPv4(ctx, host)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: directDialTimeout}
	var lastErr error
	for _, a := range addrs[:min(len(addrs), 2)] {
		c, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(a.String(), port))
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (rt *Router) dialDirectAddr(ctx context.Context, _, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	return rt.dialDirect(ctx, host, port)
}

// Tunnel carries one CONNECT tunnel. client is the browser side; clientR reads from it
// (it may hold bytes already buffered by the HTTP server).
func (rt *Router) Tunnel(client net.Conn, clientR io.Reader, host, port string, svc *Service) {
	first, isTLS, err := readFirst(client, clientR)
	if err != nil {
		client.Close()
		return
	}
	rt.route(client, clientR, host, port, svc, first, isTLS)
}

// route connects to host:port the way the service's mode says, sends the client's first
// bytes and then copies both ways. It closes client when done.
func (rt *Router) route(client net.Conn, clientR io.Reader, host, port string, svc *Service, first []byte, isTLS bool) {
	defer client.Close()

	var err error
	mode := svc.Mode
	if mode == ModeAuto && rt.warpPreferred(host) {
		mode = ModeWarp
	}

	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	var up net.Conn
	var reply []byte
	how := "direct"
	if isTLS {
		how = "direct (split ClientHello)"
	}
	switch mode {
	case ModeSplit:
		up, err = rt.dialDirect(ctx, host, port)
		if err == nil {
			err = sendFirst(up, first, isTLS)
		}
	case ModeWarp:
		how = "WARP"
		up, err = rt.dialWarp(ctx, host, port, first)
	default:
		if isTLS && !offersTLS13(first[5:]) {
			// Without TLS 1.3 the server's certificate travels in the clear and names the
			// site, so a split ClientHello cannot hide it. Such clients go straight to WARP.
			how = "WARP (client has no TLS 1.3)"
			up, err = rt.dialWarp(ctx, host, port, first)
			break
		}
		up, reply, err = rt.tryDirect(ctx, host, port, first, isTLS)
		if err != nil {
			rt.logger.Printf("%s: direct failed (%v), using WARP for %s", host, err, warpVerdictTTL)
			rt.preferWarp(host)
			how = "WARP"
			up, err = rt.dialWarp(ctx, host, port, first)
		}
	}
	cancel()
	if err == nil {
		rt.noteRoute(host, how)
	}
	if err != nil {
		rt.logger.Printf("%s: %v", host, err)
		if up != nil {
			up.Close()
		}
		return
	}
	if len(reply) > 0 {
		if _, err := client.Write(reply); err != nil {
			up.Close()
			return
		}
	}
	pipe(client, clientR, up)
}

func (rt *Router) dialWarp(ctx context.Context, host, port string, first []byte) (net.Conn, error) {
	up, err := rt.warp.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	if _, err := up.Write(first); err != nil {
		up.Close()
		return nil, err
	}
	return up, nil
}

// tryDirect connects directly, sends the (split) ClientHello and waits for the server's
// first answer. Only a TLS 1.3 ServerHello counts as success; a reset, a timeout, anything
// injected in its place, or a server that picks TLS 1.2 (its certificate would then be
// visible to the filter) is a failure. The browser has seen nothing yet, so the buffered
// ClientHello can be replayed through WARP without it noticing.
func (rt *Router) tryDirect(ctx context.Context, host, port string, first []byte, isTLS bool) (net.Conn, []byte, error) {
	up, err := rt.dialDirect(ctx, host, port)
	if err != nil {
		return nil, nil, err
	}
	if len(first) == 0 {
		return up, nil, nil
	}
	if err := sendFirst(up, first, isTLS); err != nil {
		up.Close()
		return nil, nil, err
	}
	_ = up.SetReadDeadline(time.Now().Add(firstReplyTimeout))
	reply, err := readReply(up, isTLS)
	_ = up.SetReadDeadline(time.Time{})
	if err == nil && isTLS {
		switch {
		case reply[0] != tlsHandshake:
			err = fmt.Errorf("unexpected reply (record type %#x)", reply[0])
		case !choseTLS13(reply[5:]):
			err = errors.New("server chose TLS 1.2, its certificate would be visible")
		}
	}
	if err != nil {
		up.Close()
		return nil, nil, err
	}
	return up, reply, nil
}

// readReply reads the server's first answer: for TLS, the whole first record (the
// ServerHello can span several TCP segments); otherwise whatever arrives first.
func readReply(c net.Conn, isTLS bool) ([]byte, error) {
	var buf []byte
	tmp := make([]byte, 32<<10)
	for {
		n, err := c.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if len(buf) > 0 && (!isTLS || buf[0] != tlsHandshake) {
			return buf, nil
		}
		if len(buf) >= 5 && len(buf) >= 5+int(binary.BigEndian.Uint16(buf[3:5])) {
			return buf, nil
		}
		if err != nil {
			if len(buf) == 0 {
				return nil, err
			}
			return nil, fmt.Errorf("incomplete reply: %w", err)
		}
	}
}

func sendFirst(up net.Conn, first []byte, isTLS bool) error {
	if isTLS {
		return writeSplitClientHello(up, first)
	}
	_, err := up.Write(first)
	return err
}

// HTTPTransport is used for plain-HTTP requests. A split ClientHello cannot hide a plain
// HTTP Host header, so only "split" mode sends them direct; the others use WARP.
func (rt *Router) HTTPTransport(svc *Service) http.RoundTripper {
	if svc.Mode == ModeSplit {
		return rt.directHTTP
	}
	return rt.warpHTTP
}

// pipe copies both ways until both sides are done (or one side fails).
func pipe(client net.Conn, clientR io.Reader, up net.Conn) {
	errc := make(chan error, 2)
	go func() {
		_, err := io.Copy(up, clientR)
		closeWrite(up)
		errc <- err
	}()
	go func() {
		_, err := io.Copy(client, up)
		closeWrite(client)
		errc <- err
	}()
	if err := <-errc; err == nil {
		select {
		case <-errc:
		case <-time.After(halfCloseGrace):
		}
	}
	client.Close()
	up.Close()
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}
