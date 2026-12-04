package main

import "path/filepath"

// version is overridden at release build time with -ldflags "-X main.version=v1.2.3".
var version = "dev"

const (
	appName = "splitwarp"
	// The proxy only listens on loopback; nothing outside this computer can reach it.
	listenAddr = "127.0.0.1:47890"
	pacBaseURL = "http://" + listenAddr + "/proxy.pac"
)

// appDir, installedBin, logPath, dnsListenAddr and transparentAddr are per platform
// (config_darwin.go, config_windows.go).

func servicesDir() string  { return filepath.Join(appDir(), "services") }
func warpConfPath() string { return filepath.Join(appDir(), "warp.conf") }
