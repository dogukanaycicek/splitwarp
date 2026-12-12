package main

import (
	"context"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLastHandshake(t *testing.T) {
	if got := lastHandshake("public_key=ab\nlast_handshake_time_sec=0\nlast_handshake_time_nsec=0\n"); !got.IsZero() {
		t.Errorf("no handshake read as %v", got)
	}
	got := lastHandshake("private_key=x\npublic_key=ab\nlast_handshake_time_sec=1765580000\nlast_handshake_time_nsec=500\ntx_bytes=1\n")
	if !got.Equal(time.Unix(1765580000, 500)) {
		t.Errorf("handshake read as %v", got)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestWarpRestartsDeadTunnelLive brings a tunnel up towards an address that never answers,
// checks that failed dials throw it away, and that the next dial builds a working one.
// Like TestRegisterWarpLive it registers a real WARP account.
func TestWarpRestartsDeadTunnelLive(t *testing.T) {
	if os.Getenv("SPLITWARP_LIVE_WARP") == "" {
		t.Skip("set SPLITWARP_LIVE_WARP=1 to register a real WARP account")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	profile, err := registerWarp(ctx)
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	endpoint := regexp.MustCompile(`(?m)^Endpoint = .*$`)
	path := filepath.Join(t.TempDir(), "warp.conf")
	// 192.0.2.1 is reserved for documentation: nothing there answers.
	if err := os.WriteFile(path, endpoint.ReplaceAll(profile, []byte("Endpoint = 192.0.2.1:2408")), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs syncBuffer
	resolver := newResolver()
	w := newWarp(path, resolver, log.New(&logs, "", 0))

	deadline := time.Now().Add(45 * time.Second)
	for !strings.Contains(logs.String(), "restarting the tunnel") {
		if time.Now().After(deadline) {
			t.Fatalf("dead tunnel was not restarted:\n%s", logs.String())
		}
		dctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		if c, err := w.DialContext(dctx, "tcp", "1.1.1.1:443"); err == nil {
			c.Close()
			t.Fatal("dial through a tunnel without a peer succeeded")
		}
		cancel()
	}
	w.mu.Lock()
	closed := w.tnet == nil && w.dev == nil
	w.mu.Unlock()
	if !closed {
		t.Fatal("tunnel still in place after the restart message")
	}

	if err := os.WriteFile(path, profile, 0o600); err != nil {
		t.Fatal(err)
	}
	resp, err := w.HTTPClient().Get("https://www.cloudflare.com/cdn-cgi/trace")
	if err != nil {
		t.Fatalf("after the restart: %v\n%s", err, logs.String())
	}
	defer resp.Body.Close()
	trace, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(trace), "warp=on") {
		t.Fatalf("not going through WARP:\n%s", trace)
	}

	// A site that does not answer is not a dead tunnel: the working one stays.
	dctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if c, err := w.DialContext(dctx, "tcp", "192.0.2.1:443"); err == nil {
		c.Close()
		t.Fatal("dial to a silent address succeeded")
	}
	if n := strings.Count(logs.String(), "restarting the tunnel"); n != 1 {
		t.Fatalf("working tunnel restarted:\n%s", logs.String())
	}
	t.Logf("log:\n%s", logs.String())
}
