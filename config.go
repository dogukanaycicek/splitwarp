package main

import (
	"os"
	"path/filepath"
)

// version is overridden at release build time with -ldflags "-X main.version=v1.2.3".
var version = "dev"

const (
	appName    = "splitwarp"
	agentLabel = "local.splitwarp"
	// The proxy only listens on loopback; nothing outside this Mac can reach it.
	listenAddr = "127.0.0.1:47890"
	pacBaseURL = "http://" + listenAddr + "/proxy.pac"
	// Apps that ignore the system proxy are covered through DNS: /etc/resolver sends
	// questions about the listed domains to dnsListenAddr, which answers 127.0.0.1, and the
	// connections arrive on port 443. Without root, macOS only lets us bind port 443 on all
	// addresses, so connections that do not come from this Mac are dropped.
	dnsListenAddr   = "127.0.0.1:47853"
	transparentAddr = ":443"
)

func homeDir() string {
	h, err := os.UserHomeDir()
	if err != nil {
		panic(err)
	}
	return h
}

// Everything lives under ~/Library so the background agent never needs access to
// TCC-protected folders such as ~/Documents.
func appDir() string       { return filepath.Join(homeDir(), "Library", "Application Support", appName) }
func servicesDir() string  { return filepath.Join(appDir(), "services") }
func warpConfPath() string { return filepath.Join(appDir(), "warp.conf") }
func installedBin() string { return filepath.Join(appDir(), appName) }
func logPath() string      { return filepath.Join(homeDir(), "Library", "Logs", appName+".log") }
func agentPlistPath() string {
	return filepath.Join(homeDir(), "Library", "LaunchAgents", agentLabel+".plist")
}
