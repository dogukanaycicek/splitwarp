package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The background agent and the system proxy setting are per platform (agent_darwin.go,
// agent_windows.go); these helpers are shared.

func waitForProxy() error {
	c := http.Client{Timeout: time.Second}
	for i := 0; i < 20; i++ {
		if resp, err := c.Get(pacBaseURL); err == nil {
			resp.Body.Close()
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("the agent did not start; see %s", logPath())
}

// copyExecutable installs this binary next to the config. It writes a temp file and renames
// it, so a running copy is never modified in place.
func copyExecutable(dst string) error {
	src, err := os.Executable()
	if err != nil {
		return err
	}
	if src, err = filepath.EvalSymlinks(src); err != nil {
		return err
	}
	if src == dst {
		return nil
	}
	// Windows paths are case-insensitive, so compare the files themselves too.
	if a, err := os.Stat(src); err == nil {
		if b, err := os.Stat(dst); err == nil && os.SameFile(a, b) {
			return nil
		}
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func isOurPAC(url string) bool { return strings.HasPrefix(url, pacBaseURL) }
