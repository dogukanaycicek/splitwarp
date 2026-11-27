package main

import (
	"crypto/tls"
	"net"
	"testing"
	"time"
)

// clientHello captures the ClientHello record a Go TLS client sends for cfg.
func clientHello(t *testing.T, cfg *tls.Config) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	go func() {
		_ = tls.Client(b, cfg).Handshake()
		b.Close()
	}()
	rec, isTLS, err := readFirst(a, a)
	if err != nil || !isTLS {
		t.Fatalf("readFirst: tls=%v err=%v", isTLS, err)
	}
	return rec
}

func TestClientHelloParsing(t *testing.T) {
	rec := clientHello(t, &tls.Config{ServerName: "updates.discord.com"})
	s, e, ok := findSNI(rec[5:])
	if !ok || string(rec[5+s:5+e]) != "updates.discord.com" {
		t.Fatalf("findSNI = %q, %v", rec[5+s:5+e], ok)
	}
	if !offersTLS13(rec[5:]) {
		t.Fatal("default Go client should offer TLS 1.3")
	}
	old := clientHello(t, &tls.Config{ServerName: "discord.com", MaxVersion: tls.VersionTLS12})
	if offersTLS13(old[5:]) {
		t.Fatal("TLS 1.2-only client reported as offering TLS 1.3")
	}
}

func TestSplitKeepsBytes(t *testing.T) {
	rec := clientHello(t, &tls.Config{ServerName: "discord.com"})
	a, b := net.Pipe()
	go func() {
		_ = writeSplitClientHello(a, rec)
		a.Close()
	}()
	var got []byte
	buf := make([]byte, 4096)
	_ = b.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		n, err := b.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			break
		}
	}
	// Two records whose payloads together are the original payload, cut inside the name.
	if len(got) != len(rec)+5 {
		t.Fatalf("got %d bytes, want %d", len(got), len(rec)+5)
	}
	n1 := int(got[3])<<8 | int(got[4])
	payload := append(append([]byte{}, got[5:5+n1]...), got[5+n1+5:]...)
	if string(payload) != string(rec[5:]) {
		t.Fatal("payload changed")
	}
	if s, e, _ := findSNI(rec[5:]); n1 <= s || n1 >= e {
		t.Fatalf("cut at %d, name is at %d..%d", n1, s, e)
	}
}
