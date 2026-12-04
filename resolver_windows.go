package main

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Windows has no /etc/resolver; the Name Resolution Policy Table (NRPT) does the same job:
// a rule sends DNS questions about a domain and its subdomains to the servers it names. One
// rule per listed domain points them at our DNS answerer; all other DNS questions keep going
// to the normal resolvers. Only an administrator can change NRPT rules, so this is the step
// that asks for permission (UAC), as sudo does on macOS.
//
// The same step adds one Windows Firewall rule that lets the installed program receive UDP.
// Without it, the first time the WARP tunnel starts Windows asks whether splitwarp may use
// the network and blocks it until someone answers; "Cancel" blocks WARP for good.
const (
	resolverDir   = "NRPT" // what status calls it
	nrptMarker    = "managed by " + appName + ", do not edit"
	firewallGroup = appName // the group of our firewall rule; marks it as ours
	firewallRules = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`
)

// NRPT rules are kept in the registry: local rules (what Add-DnsClientNrptRule writes) and
// rules from Group Policy. Both are read; only local rules carrying our marker are changed.
var nrptKeys = []string{
	`SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`,
	`SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`,
}

var validRuleName = regexp.MustCompile(`^\{[0-9A-Fa-f-]{36}\}$`)

type nrptRule struct {
	name      string   // registry key name, a GUID
	namespace []string // e.g. ".discord.com", "discord.com"
	servers   string
	ours      bool
}

// domains returns the domains the rule covers, without the leading dot of suffix entries.
func (r nrptRule) domains() []string {
	seen := map[string]bool{}
	var out []string
	for _, ns := range r.namespace {
		if d := normalizeHost(ns); d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

func nrptServer() string {
	host, _, _ := net.SplitHostPort(dnsListenAddr)
	return host
}

// nrptNamespace is what our rule for domain covers: its subdomains and the name itself.
func nrptNamespace(domain string) []string { return []string{"." + domain, domain} }

// upToDate reports whether r is exactly the rule we write for domain.
func (r nrptRule) upToDate(domain string) bool {
	if !r.ours || strings.TrimSpace(r.servers) != nrptServer() {
		return false
	}
	have := make([]string, len(r.namespace))
	for i, ns := range r.namespace {
		have[i] = strings.ToLower(strings.TrimSpace(ns))
	}
	want := nrptNamespace(domain)
	sort.Strings(have)
	sort.Strings(want)
	return strings.Join(have, "\x00") == strings.Join(want, "\x00")
}

func readNRPT() ([]nrptRule, error) {
	var rules []nrptRule
	for i, path := range nrptKeys {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.ENUMERATE_SUB_KEYS)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		names, err := k.ReadSubKeyNames(-1)
		k.Close()
		if err != nil {
			return nil, err
		}
		for _, name := range names {
			rk, err := registry.OpenKey(registry.LOCAL_MACHINE, path+`\`+name, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			r := nrptRule{name: name}
			r.namespace, _, _ = rk.GetStringsValue("Name")
			r.servers, _, _ = rk.GetStringValue("GenericDNSServers")
			comment, _, _ := rk.GetStringValue("Comment")
			rk.Close()
			r.ours = i == 0 && comment == nrptMarker
			rules = append(rules, r)
		}
	}
	return rules, nil
}

type nrptPlan struct {
	add      []string // listed domains that need our rule
	drop     []string // our rules (by name) that are outdated or whose domain is no longer listed
	foreign  []string // listed domains someone else's rule already covers: left alone
	firewall string   // "add" (or replace) our firewall rule, "remove" it, or "" when in place
}

func (p nrptPlan) empty() bool { return len(p.add) == 0 && len(p.drop) == 0 && p.firewall == "" }

// ourFirewallApps returns the programs our firewall rules allow. Rules are stored as
// "v2.33|Action=Allow|Dir=In|App=...|EmbedCtxt=<group>|..." and any user can read them.
func ourFirewallApps() []string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, firewallRules, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadValueNames(-1)
	var apps []string
	for _, n := range names {
		v, _, err := k.GetStringValue(n)
		if err != nil || !strings.Contains(v, "|EmbedCtxt="+firewallGroup+"|") {
			continue
		}
		f := map[string]string{}
		for _, part := range strings.Split(v, "|") {
			if key, val, ok := strings.Cut(part, "="); ok {
				f[key] = val
			}
		}
		if f["Action"] == "Allow" && f["Active"] == "TRUE" && f["Dir"] == "In" && f["Protocol"] == "17" {
			apps = append(apps, f["App"])
		}
	}
	return apps
}

// planAdmin is everything the administrator step has to change: the NRPT rules for domains
// and the firewall rule for program (wanted while any domain is listed).
func planAdmin(program string, domains []string) (nrptPlan, error) {
	rules, err := readNRPT()
	if err != nil {
		return nrptPlan{}, err
	}
	plan := planNRPT(rules, domains)
	apps := ourFirewallApps()
	have := false
	for _, a := range apps {
		have = have || strings.EqualFold(a, program)
	}
	switch {
	case len(domains) > 0 && (!have || len(apps) > 1):
		plan.firewall = "add"
	case len(domains) == 0 && len(apps) > 0:
		plan.firewall = "remove"
	}
	return plan, nil
}

// psQuote quotes s as a PowerShell string literal.
func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// planNRPT compares the existing rules with the ones the domains need.
func planNRPT(rules []nrptRule, domains []string) nrptPlan {
	var plan nrptPlan
	foreign := map[string]bool{}
	for _, r := range rules {
		if !r.ours {
			for _, d := range r.domains() {
				foreign[d] = true
			}
		}
	}
	want := map[string]bool{}
	for _, d := range domains {
		want[d] = true
	}
	have := map[string]bool{}
	for _, r := range rules {
		if !r.ours {
			continue
		}
		keep := false
		for _, d := range r.domains() {
			if want[d] && !foreign[d] && !have[d] && r.upToDate(d) {
				have[d], keep = true, true
			}
		}
		if !keep {
			plan.drop = append(plan.drop, r.name)
		}
	}
	listed := map[string]bool{}
	for _, d := range domains {
		if listed[d] {
			continue
		}
		listed[d] = true
		switch {
		case foreign[d]:
			plan.foreign = append(plan.foreign, d)
		case !have[d]:
			plan.add = append(plan.add, d)
		}
	}
	sort.Strings(plan.add)
	sort.Strings(plan.drop)
	sort.Strings(plan.foreign)
	return plan
}

// applyResolvers makes the NRPT rules match domains and puts the firewall rule for program
// in place (or removes it when no domain is listed). It runs as administrator (see
// syncResolvers) and never touches rules it did not write.
func applyResolvers(program string, domains []string) error {
	for _, d := range domains {
		if !validDomain.MatchString(d) {
			return fmt.Errorf("invalid domain %q", d)
		}
	}
	if !filepath.IsAbs(program) || !strings.EqualFold(filepath.Base(program), appName+".exe") {
		return fmt.Errorf("invalid program path %q", program)
	}
	plan, err := planAdmin(program, domains)
	if err != nil {
		return err
	}
	for _, d := range plan.foreign {
		fmt.Printf("  leaving %s alone: an NRPT rule not written by %s already covers it\n", d, appName)
	}
	if plan.empty() {
		return nil
	}
	var ps strings.Builder
	ps.WriteString("$ErrorActionPreference = 'Stop'\n")
	for _, name := range plan.drop {
		if !validRuleName.MatchString(name) {
			return fmt.Errorf("unexpected NRPT rule name %q", name)
		}
		fmt.Fprintf(&ps, "Remove-DnsClientNrptRule -Name '%s' -Force\n", name)
	}
	for _, d := range plan.add {
		ns := nrptNamespace(d)
		fmt.Fprintf(&ps, "Add-DnsClientNrptRule -Namespace '%s','%s' -NameServers '%s' -Comment '%s' -DisplayName '%s %s' | Out-Null\n",
			ns[0], ns[1], nrptServer(), nrptMarker, appName, d)
	}
	if plan.firewall != "" {
		fmt.Fprintf(&ps, "Get-NetFirewallRule -Group %s -ErrorAction SilentlyContinue | Remove-NetFirewallRule\n", psQuote(firewallGroup))
	}
	if plan.firewall == "add" {
		fmt.Fprintf(&ps, "New-NetFirewallRule -DisplayName %s -Group %s -Description %s -Direction Inbound -Protocol UDP -Program %s -Action Allow -Profile Any | Out-Null\n",
			psQuote(appName+" (WARP)"), psQuote(firewallGroup),
			psQuote("Lets the WARP fallback of "+appName+" receive replies. Managed by "+appName+"."), psQuote(program))
	}
	// Drop answers Windows has cached for these names.
	ps.WriteString("Clear-DnsClientCache\n")
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-EncodedCommand", encodePowerShell(ps.String())).CombinedOutput()
	if err != nil {
		return fmt.Errorf("powershell: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// encodePowerShell returns script as -EncodedCommand expects it: base64 of UTF-16LE.
func encodePowerShell(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// resolversInSync reports whether the NRPT and firewall rules already match the enabled
// services.
func resolversInSync(services []Service) bool {
	plan, err := planAdmin(installedBin(), enabledDomains(services))
	return err == nil && plan.empty()
}

// syncResolvers updates the NRPT rules for the enabled services and the firewall rule (nil
// removes all of ours). This is the only step that needs administrator rights, and it is
// skipped when nothing changes.
func syncResolvers(services []Service) error {
	domains := enabledDomains(services)
	plan, err := planAdmin(installedBin(), domains)
	if err != nil {
		return err
	}
	if plan.empty() {
		return nil
	}
	fmt.Printf("Updating the %s rules (for apps that ignore the proxy setting) and the firewall rule (for WARP); Windows asks for permission...\n", resolverDir)
	if windows.GetCurrentProcessToken().IsElevated() {
		return applyResolvers(installedBin(), domains)
	}
	if err := runResolversElevated(installedBin(), domains); err != nil {
		return fmt.Errorf("could not update the %s and firewall rules: %w", resolverDir, err)
	}
	return nil
}

// runResolversElevated runs "_resolvers" as administrator through UAC. Its window is hidden;
// what it prints comes back through a temporary file. The program path is passed along
// because an administrator account other than this user's has a different %LOCALAPPDATA%.
func runResolversElevated(program string, domains []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	f, err := os.CreateTemp("", appName+"-*.txt")
	if err != nil {
		return err
	}
	outPath := f.Name()
	f.Close()
	defer os.Remove(outPath)

	params := []string{"_resolvers", "-out", syscall.EscapeArg(outPath), "-program", syscall.EscapeArg(program)}
	params = append(params, domains...) // checked against validDomain by the elevated side
	code, err := shellExecuteRunAs(exe, strings.Join(params, " "))
	if data, rerr := os.ReadFile(outPath); rerr == nil {
		os.Stdout.Write(data)
	}
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("exit status %d", code)
	}
	return nil
}

// cmdApplyResolvers is the administrator half of syncResolvers:
// _resolvers [-out <file>] [-program <path>] <domain>...
func cmdApplyResolvers(args []string) error {
	program := installedBin()
	for len(args) >= 2 && strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "-out":
			f, err := os.Create(args[1])
			if err != nil {
				return err
			}
			os.Stdout, os.Stderr = f, f // closed when the process exits
		case "-program":
			program = args[1]
		default:
			return fmt.Errorf("unknown option %s", args[0])
		}
		args = args[2:]
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("_resolvers must run as administrator (it is started through UAC)")
	}
	return applyResolvers(program, args)
}

// shellExecuteInfo is SHELLEXECUTEINFOW.
type shellExecuteInfo struct {
	size        uint32
	mask        uint32
	hwnd        windows.Handle
	verb        *uint16
	file        *uint16
	parameters  *uint16
	directory   *uint16
	show        int32
	instApp     windows.Handle
	idList      uintptr
	class       *uint16
	keyClass    windows.Handle
	hotKey      uint32
	iconMonitor windows.Handle
	process     windows.Handle
}

var procShellExecuteEx = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")

// shellExecuteRunAs starts file as administrator (Windows shows the UAC prompt), waits for
// it and returns its exit code. Saying no to the prompt returns ERROR_CANCELLED.
func shellExecuteRunAs(file, params string) (uint32, error) {
	const (
		seeMaskNoCloseProcess = 0x40
		seeMaskNoAsync        = 0x100
	)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED|windows.COINIT_DISABLE_OLE1DDE); err == nil {
		defer windows.CoUninitialize()
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	f, err := windows.UTF16PtrFromString(file)
	if err != nil {
		return 0, err
	}
	p, err := windows.UTF16PtrFromString(params)
	if err != nil {
		return 0, err
	}
	info := shellExecuteInfo{mask: seeMaskNoCloseProcess | seeMaskNoAsync, verb: verb, file: f, parameters: p, show: windows.SW_HIDE}
	info.size = uint32(unsafe.Sizeof(info))
	if r, _, err := procShellExecuteEx.Call(uintptr(unsafe.Pointer(&info))); r == 0 {
		return 0, err
	}
	if info.process == 0 {
		return 0, errors.New("no process was started")
	}
	defer windows.CloseHandle(info.process)
	if _, err := windows.WaitForSingleObject(info.process, windows.INFINITE); err != nil {
		return 0, err
	}
	var code uint32
	if err := windows.GetExitCodeProcess(info.process, &code); err != nil {
		return 0, err
	}
	return code, nil
}
