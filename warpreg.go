package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

// A free Cloudflare WARP account for the fallback, created the way wgcf
// (github.com/ViRb3/wgcf) does it, so install needs no separate tool.
//
// Cloudflare answers registrations only when they look like its Android app (others get
// 429 Too Many Requests): its TLS ClientHello, headers and API version. When registration
// starts failing, take the new values from wgcf's cloudflare/api.go.
const (
	warpAPI           = "https://api.cloudflareclient.com/v0a5641"
	warpUserAgent     = "1.1.1.1/6.38.9-5641 (Android 16.0.0)"
	warpClientVersion = "a-6.38.9-5641"
	warpTermsURL      = "https://www.cloudflare.com/application/terms/"
)

// warpDevice is the part of the API's device record a WireGuard profile needs.
type warpDevice struct {
	ID     string `json:"id"`
	Token  string `json:"token"`
	Config *struct {
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
		Peers []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				Host  string `json:"host"`
				V4    string `json:"v4"`
				V6    string `json:"v6"`
				Ports []int  `json:"ports"`
			} `json:"endpoint"`
		} `json:"peers"`
	} `json:"config"`
}

// registerWarp creates a WARP account for a new key pair and returns its WireGuard profile.
func registerWarp(ctx context.Context) ([]byte, error) {
	priv, pub, err := newWarpKey()
	if err != nil {
		return nil, err
	}
	client := warpAPIClient()
	// Keys are sorted when a map is encoded, as in the request wgcf sends.
	body, _ := json.Marshal(map[string]string{
		"fcm_token":     "",
		"install_id":    "",
		"key":           base64.StdEncoding.EncodeToString(pub),
		"key_type":      "curve25519",
		"locale":        "en_US",
		"model":         "PC",
		"os_version":    "16.0.0",
		"serial_number": "",
		"tos":           time.Now().Format(time.RFC3339Nano),
		"tunnel_type":   "wireguard",
	})
	var dev warpDevice
	if err := warpCall(ctx, client, http.MethodPost, warpAPI+"/reg", "", body, &dev); err != nil {
		return nil, err
	}
	if dev.Config == nil || len(dev.Config.Peers) == 0 {
		// Not in the registration answer: ask for the device record, as wgcf generate does.
		if dev.ID == "" || dev.Token == "" {
			return nil, errors.New("registration answer has neither a config nor a device id")
		}
		if err := warpCall(ctx, client, http.MethodGet, warpAPI+"/reg/"+dev.ID, dev.Token, nil, &dev); err != nil {
			return nil, err
		}
	}
	return warpProfileText(priv, &dev)
}

// newWarpKey makes a WireGuard (Curve25519) key pair.
func newWarpKey() (priv, pub []byte, err error) {
	priv = make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		return nil, nil, err
	}
	priv[0] &= 248
	priv[31] = priv[31]&127 | 64
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	return priv, k.PublicKey().Bytes(), nil
}

// warpProfileText writes the profile in the format wgcf generate uses.
func warpProfileText(priv []byte, dev *warpDevice) ([]byte, error) {
	if dev.Config == nil || len(dev.Config.Peers) == 0 {
		return nil, errors.New("Cloudflare sent no WireGuard peer")
	}
	addr := dev.Config.Interface.Addresses
	peer := dev.Config.Peers[0]
	endpoint := peer.Endpoint.Host
	if endpoint == "" {
		host := peer.Endpoint.V4
		if host == "" {
			host = peer.Endpoint.V6
		}
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		port := 2408
		if len(peer.Endpoint.Ports) > 0 {
			port = peer.Endpoint.Ports[0]
		}
		endpoint = net.JoinHostPort(host, strconv.Itoa(port))
	}
	address := addr.V4 + "/32"
	if addr.V6 != "" {
		address += ", " + addr.V6 + "/128"
	}
	text := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s
DNS = 1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001
MTU = 1280
[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = %s
`, base64.StdEncoding.EncodeToString(priv), address, peer.PublicKey, endpoint)
	if _, err := parseWarpProfile([]byte(text)); err != nil {
		return nil, fmt.Errorf("Cloudflare sent an unusable profile: %w", err)
	}
	return []byte(text), nil
}

func warpCall(ctx context.Context, client *http.Client, method, url, token string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", warpUserAgent)
	req.Header.Set("CF-Client-Version", warpClientVersion)
	req.Header.Set("Connection", "Keep-Alive")
	if body != nil {
		req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("Cloudflare answered %s: %s", resp.Status, strings.TrimSpace(string(data[:min(len(data), 200)])))
	}
	return json.Unmarshal(data, out)
}

// warpAPIClient talks to the API directly (never through a proxy) with the Android app's
// TLS 1.2 ClientHello.
func warpAPIClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:             nil,
			DialTLSContext:    dialWarpAPI,
			ForceAttemptHTTP2: false,
		},
	}
}

func dialWarpAPI(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	raw, err := (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	conn := utls.UClient(raw, &utls.Config{
		ServerName: host,
		MinVersion: utls.VersionTLS12,
		MaxVersion: utls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	}, utls.HelloCustom)
	if err := conn.ApplyPreset(warpClientHello()); err != nil {
		raw.Close()
		return nil, err
	}
	// The app sends no session ID on a new connection; uTLS would make one up.
	conn.HandshakeState.Hello.SessionId = nil
	if err := conn.BuildHandshakeState(); err != nil {
		raw.Close()
		return nil, err
	}
	hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := conn.HandshakeContext(hctx); err != nil {
		raw.Close()
		return nil, fmt.Errorf("TLS handshake with %s: %w", host, err)
	}
	return conn, nil
}

// warpClientHello is the Android app's ClientHello, copied from wgcf.
func warpClientHello() *utls.ClientHelloSpec {
	return &utls.ClientHelloSpec{
		TLSVersMin: utls.VersionTLS12,
		TLSVersMax: utls.VersionTLS12,
		CipherSuites: []uint16{
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		},
		CompressionMethods: []uint8{0},
		Extensions: []utls.TLSExtension{
			&utls.SNIExtension{},
			&utls.ExtendedMasterSecretExtension{},
			&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateNever},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{utls.X25519, utls.CurveP256, utls.CurveP384}},
			&utls.SupportedPointsExtension{SupportedPoints: []uint8{0}},
			&utls.SessionTicketExtension{},
			&utls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}},
			&utls.StatusRequestExtension{},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.ECDSAWithP256AndSHA256,
				utls.PSSWithSHA256,
				utls.PKCS1WithSHA256,
				utls.ECDSAWithP384AndSHA384,
				utls.PSSWithSHA384,
				utls.PKCS1WithSHA384,
				utls.PSSWithSHA512,
				utls.PKCS1WithSHA512,
				utls.PKCS1WithSHA1,
			}},
			&utls.UtlsPaddingExtension{GetPaddingLen: utls.BoringPaddingStyle},
		},
	}
}

// ensureWarpProfile creates the WARP profile if there is none yet. A failure leaves
// everything else working: the split method needs no profile.
func ensureWarpProfile() {
	if _, err := os.Stat(warpConfPath()); err == nil {
		return
	}
	fmt.Printf("Creating a free Cloudflare WARP account for the fallback (terms: %s)...\n", warpTermsURL)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	profile, err := registerWarp(ctx)
	if err == nil {
		err = os.WriteFile(warpConfPath(), profile, 0o600)
	}
	if err != nil {
		fmt.Printf("Could not create it: %v\nThe split method works without it. To retry, run install again.\n", err)
		return
	}
	fmt.Println("WARP profile created.")
}
