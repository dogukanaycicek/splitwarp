// splitwarp gets the sites you choose past DPI blocks: first directly with a split TLS
// ClientHello, and through Cloudflare WARP only if that fails. Everything else on the
// computer goes direct and never touches this program. It runs on macOS and Windows.
package main

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func usage() {
	fmt.Fprintf(os.Stderr, `%[1]s %[3]s: reach blocked sites, leave everything else alone.

Usage:
  %[1]s install               Install the background agent and the system proxy (PAC) setting
  %[1]s uninstall             Remove everything install set up
  %[1]s import-warp <file>    Use a WireGuard profile for the WARP fallback (e.g. from wgcf)
  %[1]s list                  List services
  %[1]s enable <service>      Enable a service
  %[1]s disable <service>     Disable a service
  %[1]s new <name> <domain>.. Add a service (mode "auto")
  %[1]s start | stop          Start / stop the agent
  %[1]s status | logs         Show status / follow the log
  %[1]s version               Print the version
  %[1]s run                   Run in the foreground (what the agent runs)

Services live in %[2]s
Each has a mode: "auto" (split, then WARP), "split" (never WARP) or "warp" (always WARP).
`, appName, servicesDir(), version)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	args := os.Args[2:]
	var err error
	switch os.Args[1] {
	case "run":
		err = cmdRun()
	case "install":
		err = cmdInstall()
	case "uninstall":
		err = cmdUninstall()
	case "import-warp":
		err = cmdImportWarp(args)
	case "list":
		err = cmdList()
	case "enable":
		err = cmdSetEnabled(args, true)
	case "disable":
		err = cmdSetEnabled(args, false)
	case "new":
		err = cmdNew(args)
	case "start":
		err = agentStart()
	case "stop":
		if err = agentStop(); err == nil {
			fmt.Printf("Stopped. Until it starts again the listed sites do not open at all; to turn %s off for good: %s uninstall\n", appName, appName)
		}
	case "status":
		err = cmdStatus()
	case "logs":
		err = cmdLogs()
	case "version", "--version", "-v":
		fmt.Println(appName, version)
	case "_resolvers": // internal: run as administrator (sudo, UAC) by syncResolvers
		err = cmdApplyResolvers(args)
	case "_agent": // internal, Windows: what the login entry runs; keeps "run" going
		err = cmdAgent()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func cmdRun() error {
	logger := log.New(os.Stderr, "", log.LstdFlags)
	if err := ensureDefaultServices(); err != nil {
		return err
	}
	services, err := loadServices()
	if err != nil {
		return err
	}
	resolver := newResolver()
	warp := newWarp(warpConfPath(), resolver, logger)
	resolver.warp = warp
	proxy := newProxy(services, newRouter(resolver, warp, logger), logger)

	var enabled []string
	for _, s := range services {
		if s.Enabled {
			enabled = append(enabled, s.Name+" ("+string(s.Mode)+")")
		}
	}
	logger.Printf("%s %s listening on %s; services: %s; WARP profile: %v",
		appName, version, listenAddr, strings.Join(enabled, ", "), warp.Configured())

	if len(enabledDomains(services)) > 0 {
		go proxy.serveDNS(logger)
		go proxy.serveTransparent(logger)
	}

	// Apps keep their PAC download connection open; IdleTimeout closes the idle ones.
	srv := &http.Server{Addr: listenAddr, Handler: proxy, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: time.Minute, ErrorLog: logger}
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		srv.Close()
	}()
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func cmdInstall() error {
	if err := os.MkdirAll(appDir(), 0o755); err != nil {
		return err
	}
	if err := ensureDefaultServices(); err != nil {
		return err
	}
	services, err := loadServices()
	if err != nil {
		return err
	}
	if err := agentStop(); err != nil {
		return err
	}
	if err := copyExecutable(installedBin()); err != nil {
		return err
	}
	if err := writeAgentConfig(); err != nil {
		return err
	}
	if err := agentStart(); err != nil {
		return err
	}
	fmt.Println("Agent running. Setting the system proxy config...")
	if err := enablePAC(); err != nil {
		return err
	}
	if err := syncResolvers(services); err != nil {
		return fmt.Errorf("%w\nEverything else is installed. Run '%s install' again in a terminal to finish", err, appName)
	}
	fmt.Println("Installed. It starts automatically when you log in.")
	if _, err := os.Stat(warpConfPath()); err != nil {
		fmt.Printf("No WARP profile yet: only the direct (split) method is available.\nTo enable the fallback: %s import-warp <wireguard.conf>\n", appName)
	}
	return cmdList()
}

func cmdUninstall() error {
	// DNS first: while our resolver files exist, the listed names only resolve through the agent.
	if err := syncResolvers(nil); err != nil {
		return err
	}
	if err := disablePAC(); err != nil {
		return err
	}
	if err := agentStop(); err != nil {
		return err
	}
	if err := removeAgentConfig(); err != nil {
		return err
	}
	if err := os.Remove(installedBin()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fmt.Printf("Removed. Services and the WARP profile are kept in %q; delete that folder to remove them too.\n", appDir())
	return nil
}

func cmdImportWarp(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: %s import-warp <wireguard.conf>", appName)
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	if _, err := parseWarpProfile(data); err != nil {
		return fmt.Errorf("%s: %w", args[0], err)
	}
	if err := os.MkdirAll(appDir(), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(warpConfPath(), data, 0o600); err != nil {
		return err
	}
	fmt.Printf("WARP profile saved to %q.\n", warpConfPath())
	return agentRestart()
}

func cmdList() error {
	if err := ensureDefaultServices(); err != nil {
		return err
	}
	services, err := loadServices()
	if err != nil {
		return err
	}
	fmt.Println("Services:")
	for _, s := range services {
		box := "[ ]"
		if s.Enabled {
			box = "[x]"
		}
		fmt.Printf("  %s %-12s %-6s %d domains\n", box, s.Name, s.Mode, len(s.Domains))
	}
	return nil
}

func cmdSetEnabled(args []string, enabled bool) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: %s enable|disable <service>", appName)
	}
	path := serviceFile(args[0])
	s, err := readService(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("no such service: %s (see: %s list)", args[0], appName)
		}
		return err
	}
	s.Enabled = enabled
	if err := writeService(path, s); err != nil {
		return err
	}
	return applyServiceChange()
}

func cmdNew(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: %s new <name> <domain> [domain...]", appName)
	}
	if err := ensureDefaultServices(); err != nil {
		return err
	}
	name := args[0]
	if strings.ContainsAny(name, `/\. `) {
		return fmt.Errorf("invalid service name %q", name)
	}
	path := serviceFile(name)
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s already exists: %s", name, path)
	}
	s := Service{Name: name, Enabled: true, Mode: ModeAuto}
	for _, d := range args[1:] {
		s.Domains = append(s.Domains, normalizeHost(d))
	}
	if err := writeService(path, s); err != nil {
		return err
	}
	fmt.Printf("Created %s\n", path)
	return applyServiceChange()
}

func applyServiceChange() error {
	if !agentLoaded() {
		fmt.Println("Saved. The agent is not running; the change applies when it starts.")
		return cmdList()
	}
	services, err := loadServices()
	if err != nil {
		return err
	}
	if err := agentRestart(); err != nil {
		return err
	}
	if err := refreshPAC(); err != nil {
		fmt.Println("Saved, but browsers may need a restart to see the change:", err)
	}
	if err := syncResolvers(services); err != nil {
		return err
	}
	return cmdList()
}

func cmdStatus() error {
	fmt.Println(appName, version)
	if pid := agentPID(); pid != "" {
		fmt.Printf("Agent: running (pid %s), proxy %s\n", pid, listenAddr)
	} else if agentLoaded() {
		fmt.Println("Agent: loaded but not running; see", logPath())
	} else {
		fmt.Println("Agent: not running")
	}
	fmt.Println("System proxy config (PAC):")
	for _, l := range pacStatus() {
		fmt.Println(l)
	}
	if services, err := loadServices(); err == nil {
		state := "in place"
		if !resolversInSync(services) {
			state = "out of date (run: " + appName + " install)"
		}
		fmt.Printf("DNS for apps that ignore the proxy (%s): %s\n", resolverDir, state)
	}
	if _, err := os.Stat(warpConfPath()); err == nil {
		fmt.Println("WARP fallback: configured")
	} else {
		fmt.Println("WARP fallback: no profile")
	}
	return cmdList()
}

func cmdLogs() error {
	cmd := logsCommand()
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}
