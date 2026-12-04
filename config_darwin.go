package main

import (
	"os"
	"path/filepath"
)

const (
	agentLabel = "local.splitwarp"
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
func installedBin() string { return filepath.Join(appDir(), appName) }
func logPath() string      { return filepath.Join(homeDir(), "Library", "Logs", appName+".log") }
func agentPlistPath() string {
	return filepath.Join(homeDir(), "Library", "LaunchAgents", agentLabel+".plist")
}
