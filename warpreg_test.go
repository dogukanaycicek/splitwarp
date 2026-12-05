package main

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNewWarpKey(t *testing.T) {
	priv, pub, err := newWarpKey()
	if err != nil {
		t.Fatal(err)
	}
	if priv[0]&7 != 0 || priv[31]&128 != 0 || priv[31]&64 == 0 {
		t.Fatalf("private key not clamped: %x", priv)
	}
	k, _ := ecdh.X25519().NewPrivateKey(priv)
	if string(k.PublicKey().Bytes()) != string(pub) || len(pub) != 32 {
		t.Fatal("public key does not belong to the private key")
	}
}

func TestWarpProfileText(t *testing.T) {
	peerKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	priv := make([]byte, 32)
	priv[31] = 64
	for _, tc := range []struct {
		name, endpoint, want string
	}{
		{"host given", `{"host":"engage.cloudflareclient.com:2408","v4":"162.159.192.1:0","v6":"[2606:4700:d0::a29f:c001]:0"}`, "engage.cloudflareclient.com:2408"},
		{"address and ports", `{"v4":"162.159.192.5:0","v6":"[2606:4700:d0::a29f:c005]:0","ports":[500,2408]}`, "162.159.192.5:500"},
		{"address only", `{"v4":"162.159.192.5","v6":""}`, "162.159.192.5:2408"},
	} {
		var dev warpDevice
		answer := `{"id":"x","token":"y","config":{"interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110:8a36::1"}},` +
			`"peers":[{"public_key":"` + peerKey + `","endpoint":` + tc.endpoint + `}]}}`
		if err := json.Unmarshal([]byte(answer), &dev); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		text, err := warpProfileText(priv, &dev)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		p, err := parseWarpProfile(text)
		if err != nil {
			t.Fatalf("%s: %v\n%s", tc.name, err, text)
		}
		if got := net.JoinHostPort(p.endpointHost, strconv.Itoa(int(p.endpointPort))); got != tc.want {
			t.Errorf("%s: endpoint %s, want %s", tc.name, got, tc.want)
		}
		if len(p.addresses) != 2 || p.addresses[0].String() != "172.16.0.2" || string(p.privateKey) != string(priv) {
			t.Errorf("%s: wrong profile\n%s", tc.name, text)
		}
	}

	if _, err := warpProfileText(priv, &warpDevice{}); err == nil {
		t.Error("answer without a config accepted")
	}
}

// TestRegisterWarpLive creates a real WARP account and opens https://www.cloudflare.com
// through it. It only runs with SPLITWARP_LIVE_WARP=1, since every run registers a device.
func TestRegisterWarpLive(t *testing.T) {
	if os.Getenv("SPLITWARP_LIVE_WARP") == "" {
		t.Skip("set SPLITWARP_LIVE_WARP=1 to register a real WARP account")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	profile, err := registerWarp(ctx)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "warp.conf")
	if err := os.WriteFile(path, profile, 0o600); err != nil {
		t.Fatal(err)
	}
	resolver := newResolver()
	w := newWarp(path, resolver, log.New(io.Discard, "", 0))
	resolver.warp = w
	resp, err := w.HTTPClient().Get("https://www.cloudflare.com/cdn-cgi/trace")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	trace, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(trace), "warp=on") {
		t.Fatalf("not going through WARP:\n%s", trace)
	}
}
