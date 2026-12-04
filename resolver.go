package main

import "regexp"

// The DNS redirect for apps that ignore the proxy is per platform: /etc/resolver on macOS
// (resolver_darwin.go), NRPT rules on Windows (resolver_windows.go). Both only ever write
// names that pass this check, since they are handed to a step that runs as administrator.
var validDomain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
