package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

//go:embed services/*.json
var defaultServicesFS embed.FS

// Mode decides how a service's connections leave this computer.
type Mode string

const (
	// ModeAuto tries a direct connection with a split ClientHello first and falls back to WARP.
	ModeAuto Mode = "auto"
	// ModeSplit always goes direct with a split ClientHello; WARP is never used.
	ModeSplit Mode = "split"
	// ModeWarp always goes through the WARP tunnel.
	ModeWarp Mode = "warp"
)

type Service struct {
	Name    string   `json:"name"`
	Enabled bool     `json:"enabled"`
	Mode    Mode     `json:"mode"`
	Domains []string `json:"domains"`
}

// enabledDomains returns the domains of all enabled services, sorted and without duplicates.
func enabledDomains(services []Service) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range services {
		if !s.Enabled {
			continue
		}
		for _, d := range s.Domains {
			if d != "" && !seen[d] {
				seen[d] = true
				out = append(out, d)
			}
		}
	}
	sort.Strings(out)
	return out
}

// ensureDefaultServices copies the bundled service files on first use. Existing files are never overwritten.
func ensureDefaultServices() error {
	dir := servicesDir()
	if _, err := os.Stat(dir); err == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	entries, err := fs.ReadDir(defaultServicesFS, "services")
	if err != nil {
		return err
	}
	for _, e := range entries {
		data, err := defaultServicesFS.ReadFile("services/" + e.Name())
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func serviceFile(name string) string { return filepath.Join(servicesDir(), name+".json") }

func readService(path string) (Service, error) {
	var s Service
	data, err := os.ReadFile(path)
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return s, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	if s.Name == "" {
		s.Name = strings.TrimSuffix(filepath.Base(path), ".json")
	}
	if s.Mode == "" {
		s.Mode = ModeAuto
	}
	switch s.Mode {
	case ModeAuto, ModeSplit, ModeWarp:
	default:
		return s, fmt.Errorf("%s: unknown mode %q (use auto, split or warp)", filepath.Base(path), s.Mode)
	}
	for i, d := range s.Domains {
		s.Domains[i] = normalizeHost(d)
	}
	return s, nil
}

func writeService(path string, s Service) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func loadServices() ([]Service, error) {
	files, err := filepath.Glob(filepath.Join(servicesDir(), "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	var out []Service
	for _, f := range files {
		s, err := readService(f)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func normalizeHost(h string) string {
	return strings.Trim(strings.ToLower(strings.TrimSpace(h)), ".")
}

// matcher maps every domain of the enabled services to its service.
type matcher map[string]*Service

func newMatcher(services []Service) matcher {
	m := matcher{}
	for i := range services {
		s := &services[i]
		if !s.Enabled {
			continue
		}
		for _, d := range s.Domains {
			if d != "" {
				m[d] = s
			}
		}
	}
	return m
}

// match returns the service for host or any of its parent domains, or nil.
func (m matcher) match(host string) *Service {
	host = normalizeHost(host)
	for {
		if s, ok := m[host]; ok {
			return s
		}
		i := strings.IndexByte(host, '.')
		if i < 0 {
			return nil
		}
		host = host[i+1:]
	}
}
