package main

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------- launchd (per-user agent, no root)

func agentTarget() string { return "gui/" + strconv.Itoa(os.Getuid()) + "/" + agentLabel }

func agentLoaded() bool { return exec.Command("launchctl", "print", agentTarget()).Run() == nil }

func agentPID() string {
	out, err := exec.Command("launchctl", "print", agentTarget()).Output()
	if err != nil {
		return ""
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), " = "); ok && k == "pid" {
			return v
		}
	}
	return ""
}

func launchctl(args ...string) error {
	out, err := exec.Command("launchctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("launchctl %s: %v: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return nil
}

func agentStart() error {
	if agentLoaded() {
		return nil
	}
	if _, err := os.Stat(agentPlistPath()); err != nil {
		return fmt.Errorf("not installed (run: %s install)", appName)
	}
	if err := launchctl("bootstrap", "gui/"+strconv.Itoa(os.Getuid()), agentPlistPath()); err != nil {
		return err
	}
	return waitForProxy()
}

func agentStop() error {
	if !agentLoaded() {
		return nil
	}
	return launchctl("bootout", agentTarget())
}

// agentRestart makes a running agent pick up changed services or a new WARP profile.
func agentRestart() error {
	if !agentLoaded() {
		return nil
	}
	if err := launchctl("kickstart", "-k", agentTarget()); err != nil {
		return err
	}
	return waitForProxy()
}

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

func writeAgentPlist() error {
	esc := func(s string) string {
		var b strings.Builder
		_ = xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>%s</string>
  <key>ProgramArguments</key>
  <array><string>%s</string><string>run</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>5</integer>
  <key>StandardOutPath</key><string>%s</string>
  <key>StandardErrorPath</key><string>%s</string>
</dict>
</plist>
`, esc(agentLabel), esc(installedBin()), esc(logPath()), esc(logPath()))
	if err := os.MkdirAll(filepath.Dir(agentPlistPath()), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(logPath()), 0o755); err != nil {
		return err
	}
	return os.WriteFile(agentPlistPath(), []byte(plist), 0o644)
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

// ---------------------------------------------------------------- system proxy (PAC) setting

func networkServices() ([]string, error) {
	out, err := exec.Command("networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return nil, err
	}
	var svcs []string
	for i, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		l = strings.TrimSpace(l)
		if i == 0 || l == "" || strings.HasPrefix(l, "*") { // header line; "*" = disabled service
			continue
		}
		svcs = append(svcs, l)
	}
	return svcs, nil
}

func currentPAC(svc string) (url string, enabled bool) {
	out, _ := exec.Command("networksetup", "-getautoproxyurl", svc).Output()
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), ": ")
		switch k {
		case "URL":
			url = v
		case "Enabled":
			enabled = v == "Yes"
		}
	}
	return url, enabled
}

func isOurPAC(url string) bool { return strings.HasPrefix(url, pacBaseURL) }

// networksetupChecked runs networksetup and checks the result with verify. If it did not
// take effect (no admin rights), it is retried with sudo.
func networksetupChecked(verify func() bool, args ...string) error {
	_ = exec.Command("networksetup", args...).Run()
	if verify() {
		return nil
	}
	cmd := exec.Command("sudo", append([]string{"networksetup"}, args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return err
	}
	if !verify() {
		return fmt.Errorf("networksetup %s did not take effect", strings.Join(args, " "))
	}
	return nil
}

// enablePAC points every active network service at our PAC file. A new ?v= value makes
// browsers fetch the file again after services change.
func enablePAC() error {
	svcs, err := networkServices()
	if err != nil {
		return err
	}
	url := fmt.Sprintf("%s?v=%d", pacBaseURL, time.Now().Unix())
	for _, s := range svcs {
		if cur, on := currentPAC(s); on && cur != "" && cur != "(null)" && !isOurPAC(cur) {
			fmt.Printf("  skipping %q: it already uses another proxy config (%s)\n", s, cur)
			continue
		}
		verify := func() bool { cur, on := currentPAC(s); return on && cur == url }
		if err := networksetupChecked(verify, "-setautoproxyurl", s, url); err != nil {
			return fmt.Errorf("%s: %w", s, err)
		}
	}
	return nil
}

// refreshPAC re-sets the PAC URL only where ours is active, so browsers reload it.
func refreshPAC() error {
	svcs, err := networkServices()
	if err != nil {
		return err
	}
	for _, s := range svcs {
		if cur, on := currentPAC(s); on && isOurPAC(cur) {
			return enablePAC()
		}
	}
	return nil
}

func disablePAC() error {
	svcs, err := networkServices()
	if err != nil {
		return err
	}
	for _, s := range svcs {
		cur, on := currentPAC(s)
		if !on || !isOurPAC(cur) {
			continue
		}
		verify := func() bool { _, on := currentPAC(s); return !on }
		if err := networksetupChecked(verify, "-setautoproxystate", s, "off"); err != nil {
			return fmt.Errorf("%s: %w", s, err)
		}
	}
	return nil
}

func pacStatus() []string {
	svcs, _ := networkServices()
	var lines []string
	for _, s := range svcs {
		cur, on := currentPAC(s)
		state := "off"
		if on && isOurPAC(cur) {
			state = "on"
		} else if on {
			state = "other PAC: " + cur
		}
		lines = append(lines, fmt.Sprintf("  %-20s %s", s, state))
	}
	return lines
}
