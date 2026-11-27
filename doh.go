package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DNS-over-HTTPS endpoints, addressed by IP so no plain DNS lookup is ever needed.
// The ISP's resolver is never asked about the routed domains.
var dohEndpoints = []string{
	"https://1.1.1.1/dns-query",
	"https://1.0.0.1/dns-query",
}

const (
	dohTimeout = 5 * time.Second
	minDNSTTL  = time.Minute
	maxDNSTTL  = time.Hour
)

type dnsEntry struct {
	addrs   []netip.Addr
	expires time.Time
}

type Resolver struct {
	direct *http.Client
	warp   *Warp // optional; used when DoH cannot be reached directly

	mu    sync.Mutex
	cache map[string]dnsEntry
}

func newResolver() *Resolver {
	return &Resolver{
		direct: &http.Client{
			Timeout:   dohTimeout,
			Transport: &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, IdleConnTimeout: 90 * time.Second},
		},
		cache: map[string]dnsEntry{},
	}
}

// LookupIPv4 resolves host to IPv4 addresses, falling back to DoH through WARP.
func (r *Resolver) LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	return r.lookup(ctx, host, true)
}

func (r *Resolver) lookup(ctx context.Context, host string, allowWarp bool) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap()}, nil
	}
	host = normalizeHost(host)

	r.mu.Lock()
	e, ok := r.cache[host]
	r.mu.Unlock()
	if ok && time.Now().Before(e.expires) {
		return e.addrs, nil
	}

	query, err := buildQuery(host)
	if err != nil {
		return nil, err
	}
	addrs, ttl, err := exchange(ctx, r.direct, query)
	if err != nil && allowWarp && r.warp != nil && r.warp.Configured() {
		var werr error
		if addrs, ttl, werr = exchange(ctx, r.warp.HTTPClient(), query); werr == nil {
			err = nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}

	r.mu.Lock()
	r.cache[host] = dnsEntry{addrs: addrs, expires: time.Now().Add(ttl)}
	r.mu.Unlock()
	return addrs, nil
}

func buildQuery(host string) ([]byte, error) {
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return nil, fmt.Errorf("bad host name %q: %w", host, err)
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{RecursionDesired: true}, // ID 0, as RFC 8484 recommends
		Questions: []dnsmessage.Question{
			{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
		},
	}
	return msg.Pack()
}

func exchange(ctx context.Context, client *http.Client, query []byte) ([]netip.Addr, time.Duration, error) {
	var lastErr error
	for _, ep := range dohEndpoints {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep, bytes.NewReader(query))
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("%s: HTTP %d", ep, resp.StatusCode)
			continue
		}
		addrs, ttl, err := parseAnswer(body)
		if err != nil {
			lastErr = err
			continue
		}
		return addrs, ttl, nil
	}
	return nil, 0, lastErr
}

func parseAnswer(b []byte) ([]netip.Addr, time.Duration, error) {
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil {
		return nil, 0, err
	}
	if h.RCode != dnsmessage.RCodeSuccess {
		return nil, 0, fmt.Errorf("DNS error: %s", h.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, 0, err
	}
	var addrs []netip.Addr
	minTTL := uint32(math.MaxUint32)
	for {
		ah, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, 0, err
		}
		if ah.Type != dnsmessage.TypeA {
			if err := p.SkipAnswer(); err != nil {
				return nil, 0, err
			}
			continue
		}
		a, err := p.AResource()
		if err != nil {
			return nil, 0, err
		}
		addrs = append(addrs, netip.AddrFrom4(a.A))
		minTTL = min(minTTL, ah.TTL)
	}
	if len(addrs) == 0 {
		return nil, 0, errors.New("no IPv4 address")
	}
	ttl := min(max(time.Duration(minTTL)*time.Second, minDNSTTL), maxDNSTTL)
	return addrs, ttl, nil
}
