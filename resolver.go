package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// macOS reads /etc/resolver/<domain> and sends questions about that domain and all its
// subdomains to the nameserver named in the file. One file per listed domain points them
// at our DNS answerer; all other DNS questions keep going to the normal resolvers.
const (
	resolverDir    = "/etc/resolver"
	resolverMarker = "# managed by " + appName + ", do not edit"
)

var validDomain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

func resolverContent() string {
	host, port, _ := net.SplitHostPort(dnsListenAddr)
	return resolverMarker + "\nnameserver " + host + "\nport " + port + "\n"
}

func isOurResolver(content string) bool { return strings.HasPrefix(content, resolverMarker+"\n") }

type resolverPlan struct {
	write   []string // missing or outdated files of ours
	remove  []string // files of ours for domains no longer listed
	foreign []string // listed domains that already have someone else's file: left alone
}

func (p resolverPlan) empty() bool { return len(p.write) == 0 && len(p.remove) == 0 }

// planResolvers compares dir with the files the domains need.
func planResolvers(dir string, domains []string) (resolverPlan, error) {
	var plan resolverPlan
	existing := map[string]string{}
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return plan, err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		if data, err := os.ReadFile(filepath.Join(dir, e.Name())); err == nil {
			existing[e.Name()] = string(data)
		}
	}
	want := map[string]bool{}
	for _, d := range domains {
		want[d] = true
		content, ok := existing[d]
		switch {
		case !ok:
			plan.write = append(plan.write, d)
		case !isOurResolver(content):
			plan.foreign = append(plan.foreign, d)
		case content != resolverContent():
			plan.write = append(plan.write, d)
		}
	}
	for name, content := range existing {
		if isOurResolver(content) && !want[name] {
			plan.remove = append(plan.remove, name)
		}
	}
	sort.Strings(plan.write)
	sort.Strings(plan.remove)
	sort.Strings(plan.foreign)
	return plan, nil
}

// applyResolvers makes dir match domains. It runs as root (see syncResolvers) and never
// touches files it did not write.
func applyResolvers(dir string, domains []string) error {
	for _, d := range domains {
		if !validDomain.MatchString(d) {
			return fmt.Errorf("invalid domain %q", d)
		}
	}
	plan, err := planResolvers(dir, domains)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, name := range plan.remove {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	for _, name := range plan.write {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(resolverContent()), 0o644); err != nil {
			return err
		}
	}
	for _, name := range plan.foreign {
		fmt.Printf("  leaving %s alone: it was not written by %s\n", filepath.Join(dir, name), appName)
	}
	// Drop answers macOS has cached for these names.
	_ = exec.Command("dscacheutil", "-flushcache").Run()
	_ = exec.Command("killall", "-HUP", "mDNSResponder").Run()
	return nil
}

// resolversInSync reports whether /etc/resolver already matches the enabled services.
func resolversInSync(services []Service) bool {
	plan, err := planResolvers(resolverDir, enabledDomains(services))
	return err == nil && plan.empty()
}

// syncResolvers updates /etc/resolver for the enabled services (nil removes all our
// files). This is the only step that needs an administrator password, and it is skipped
// when nothing changes.
func syncResolvers(services []Service) error {
	domains := enabledDomains(services)
	plan, err := planResolvers(resolverDir, domains)
	if err != nil {
		return err
	}
	if plan.empty() {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	fmt.Printf("Updating %s so apps that ignore the proxy setting are covered too (macOS asks for your password)...\n", resolverDir)
	cmd := exec.Command("sudo", append([]string{exe, "_resolvers"}, domains...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("could not update %s: %w", resolverDir, err)
	}
	return nil
}

// cmdApplyResolvers is the root half of syncResolvers.
func cmdApplyResolvers(domains []string) error {
	if os.Geteuid() != 0 {
		return errors.New("_resolvers must run as root (it is called through sudo)")
	}
	return applyResolvers(resolverDir, domains)
}
