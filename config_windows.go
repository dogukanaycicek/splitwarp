package main

import (
	"os"
	"path/filepath"
)

const (
	// Apps that ignore the system proxy are covered through DNS: NRPT rules send questions
	// about the listed domains to dnsListenAddr, which answers 127.0.0.1, and the connections
	// arrive on port 443. An NRPT rule cannot name a port, so the DNS answerer needs port 53.
	// Windows lets any user bind these ports, and only on loopback: nothing else can reach them.
	dnsListenAddr   = "127.0.0.1:53"
	transparentAddr = "127.0.0.1:443"
)

// Everything lives in %LOCALAPPDATA%\splitwarp: per user, and never synced by OneDrive.
func appDir() string {
	d, err := os.UserCacheDir() // %LOCALAPPDATA% on Windows
	if err != nil {
		panic(err)
	}
	return filepath.Join(d, appName)
}
func installedBin() string { return filepath.Join(appDir(), appName+".exe") }
func logPath() string      { return filepath.Join(appDir(), appName+".log") }
