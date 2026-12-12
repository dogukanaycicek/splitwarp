package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Used only if the WARP endpoint name cannot be resolved.
var fallbackWarpEndpoint = netip.MustParseAddr("162.159.192.1")

type warpProfile struct {
	privateKey    []byte
	peerPublicKey []byte
	addresses     []netip.Addr
	endpointHost  string
	endpointPort  uint16
	mtu           int
}

// parseWarpProfile reads a standard WireGuard config (as produced by wgcf or the
// WireGuard apps). DNS and AllowedIPs are ignored: the tunnel only carries what we dial.
func parseWarpProfile(data []byte) (*warpProfile, error) {
	p := &warpProfile{mtu: 1280}
	section := ""
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		var err error
		switch section + "." + k {
		case "interface.privatekey":
			p.privateKey, err = decodeKey(v)
		case "interface.address":
			for _, part := range strings.Split(v, ",") {
				part = strings.TrimSpace(part)
				if pfx, perr := netip.ParsePrefix(part); perr == nil {
					p.addresses = append(p.addresses, pfx.Addr())
				} else if a, aerr := netip.ParseAddr(part); aerr == nil {
					p.addresses = append(p.addresses, a)
				} else {
					err = fmt.Errorf("bad Address %q", part)
				}
			}
		case "interface.mtu":
			p.mtu, err = strconv.Atoi(v)
		case "peer.publickey":
			p.peerPublicKey, err = decodeKey(v)
		case "peer.endpoint":
			var port string
			p.endpointHost, port, err = net.SplitHostPort(v)
			if err == nil {
				var n uint64
				n, err = strconv.ParseUint(port, 10, 16)
				p.endpointPort = uint16(n)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k, err)
		}
	}
	switch {
	case p.privateKey == nil:
		return nil, errors.New("missing PrivateKey")
	case p.peerPublicKey == nil:
		return nil, errors.New("missing peer PublicKey")
	case len(p.addresses) == 0:
		return nil, errors.New("missing Address")
	case p.endpointHost == "":
		return nil, errors.New("missing Endpoint")
	}
	return p, nil
}

func decodeKey(s string) ([]byte, error) {
	k, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(k) != 32 {
		return nil, errors.New("not a WireGuard key")
	}
	return k, nil
}

// Warp is a WireGuard tunnel to Cloudflare WARP that runs entirely inside this process
// (userspace network stack): no network interface, no route changes, no root. It is only
// brought up the first time something needs it.
type Warp struct {
	path     string
	resolver *Resolver
	logger   *log.Logger

	mu   sync.Mutex
	tnet *netstack.Net
	dev  *device.Device
	up   time.Time // when this tunnel was brought up
	http *http.Client
}

// A working tunnel renews its session with Cloudflare every two minutes (the 25 s keepalive
// keeps traffic going), so a tunnel without a handshake for longer than warpDeadAfter, or
// without any in its first warpFirstHandshake, gets no answers. It can stay that way until
// the program restarts, so a failed dial then throws it away and the next one builds a new
// tunnel: new socket, new handshake.
const (
	warpDeadAfter      = 3 * time.Minute
	warpFirstHandshake = 15 * time.Second
)

func newWarp(path string, resolver *Resolver, logger *log.Logger) *Warp {
	w := &Warp{path: path, resolver: resolver, logger: logger}
	w.http = &http.Client{
		Timeout:   8 * time.Second,
		Transport: &http.Transport{Proxy: nil, DialContext: w.DialContext, ForceAttemptHTTP2: true},
	}
	return w
}

func (w *Warp) Configured() bool {
	_, err := os.Stat(w.path)
	return err == nil
}

// HTTPClient makes HTTP requests through the tunnel (used for DoH when direct DoH fails).
func (w *Warp) HTTPClient() *http.Client { return w.http }

func (w *Warp) start(ctx context.Context) (*netstack.Net, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.tnet != nil {
		return w.tnet, nil
	}
	data, err := os.ReadFile(w.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("no WARP profile (run %s install again to create one)", appName)
		}
		return nil, err
	}
	prof, err := parseWarpProfile(data)
	if err != nil {
		return nil, fmt.Errorf("WARP profile: %w", err)
	}

	ep := fallbackWarpEndpoint
	if a, err := w.resolver.lookup(ctx, prof.endpointHost, false); err == nil {
		ep = a[0]
	} else {
		w.logger.Printf("warp: cannot resolve %s (%v), using %s", prof.endpointHost, err, ep)
	}
	endpoint := netip.AddrPortFrom(ep, prof.endpointPort)

	tun, tnet, err := netstack.CreateNetTUN(prof.addresses, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, prof.mtu)
	if err != nil {
		return nil, err
	}
	level := device.LogLevelError
	if os.Getenv("SPLITWARP_DEBUG") != "" {
		level = device.LogLevelVerbose
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(level, "warp: "))
	ipc := fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s\npersistent_keepalive_interval=25\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\n",
		hex.EncodeToString(prof.privateKey), hex.EncodeToString(prof.peerPublicKey), endpoint)
	if err := dev.IpcSet(ipc); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}
	w.dev, w.tnet, w.up = dev, tnet, time.Now()
	w.logger.Printf("warp: tunnel up (endpoint %s)", endpoint)
	return tnet, nil
}

// DialContext opens a TCP connection through the WARP tunnel.
func (w *Warp) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	tnet, err := w.start(ctx)
	if err != nil {
		return nil, err
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, err
	}
	addrs, err := w.resolver.LookupIPv4(ctx, host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, a := range addrs[:min(len(addrs), 2)] {
		c, err := tnet.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(a, uint16(port)))
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	w.restartIfDead(tnet)
	return nil, fmt.Errorf("warp dial %s: %w", address, lastErr)
}

// restartIfDead closes the tunnel tnet belongs to if Cloudflare stopped answering it.
func (w *Warp) restartIfDead(tnet *netstack.Net) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.tnet != tnet || w.dev == nil {
		return // already replaced
	}
	ipc, err := w.dev.IpcGet()
	if err != nil {
		return
	}
	last := lastHandshake(ipc)
	switch {
	case last.IsZero() && time.Since(w.up) > warpFirstHandshake:
		w.logger.Printf("warp: no answer from Cloudflare in %s, restarting the tunnel", time.Since(w.up).Round(time.Second))
	case !last.IsZero() && time.Since(last) > warpDeadAfter:
		w.logger.Printf("warp: no answer from Cloudflare since %s, restarting the tunnel", last.Format(time.TimeOnly))
	default:
		return
	}
	w.dev.Close()
	w.dev, w.tnet = nil, nil
}

// lastHandshake reads the peer's last handshake from the device's configuration dump
// (the WireGuard UAPI format); zero if there has been none.
func lastHandshake(ipc string) time.Time {
	var sec, nsec int64
	for _, line := range strings.Split(ipc, "\n") {
		k, v, _ := strings.Cut(line, "=")
		switch k {
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			nsec, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	if sec == 0 && nsec == 0 {
		return time.Time{}
	}
	return time.Unix(sec, nsec)
}
