package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// ---------------------------------------------------------------- login entry and supervisor (per user, no admin)
//
// On macOS launchd does two jobs that are split up here:
//   - starting at login: a value under HKCU\...\CurrentVersion\Run. It shows in Task
//     Manager > Startup apps, where it can be turned off.
//   - KeepAlive: "_agent" runs "run" and starts it again 5 seconds after it exits (launchd's
//     ThrottleInterval), with its output going to the log (StandardOutPath).
// The installed copy is marked as a windowed program, so neither opens a console window.

const (
	runKey       = `Software\Microsoft\Windows\CurrentVersion\Run`
	agentMutex   = `Local\splitwarp-agent` // held by the supervisor while it runs
	restartDelay = 5 * time.Second
	stillActive  = 259 // GetExitCodeProcess value for a process that has not exited
)

// agent.pid holds the process id of the running "run" child; the supervisor writes it.
func agentPIDPath() string { return filepath.Join(appDir(), "agent.pid") }

// writeAgentConfig makes the installed copy windowless and has Windows start it at login.
func writeAgentConfig() error {
	if err := markGUI(installedBin()); err != nil {
		return fmt.Errorf("%s: %w", installedBin(), err)
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue(appName, `"`+installedBin()+`" _agent`)
}

func removeAgentConfig() error {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.DeleteValue(appName); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

func agentConfigured() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	_, _, err = k.GetStringValue(appName)
	return err == nil
}

// markGUI changes the Subsystem field of a Windows executable from console to GUI. That is
// the only difference "go build -ldflags -H=windowsgui" makes, so Windows then opens no
// console window for it. Only the installed copy is changed: the splitwarp.exe people run in
// a terminal stays a console program and keeps printing its output.
func markGUI(path string) error {
	const (
		subsystemGUI     = 2
		subsystemConsole = 3
	)
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	var b [4]byte
	if _, err := f.ReadAt(b[:], 0x3c); err != nil { // e_lfanew: where the PE header starts
		return err
	}
	pe := int64(binary.LittleEndian.Uint32(b[:]))
	if _, err := f.ReadAt(b[:], pe); err != nil || string(b[:]) != "PE\x00\x00" {
		return errors.New("not a Windows executable")
	}
	// Signature (4) and file header (20), then the optional header; Subsystem is at offset
	// 68 in it for both 32- and 64-bit executables.
	off := pe + 4 + 20 + 68
	if _, err := f.ReadAt(b[:2], off); err != nil {
		return err
	}
	switch binary.LittleEndian.Uint16(b[:2]) {
	case subsystemGUI:
		return nil
	case subsystemConsole:
		binary.LittleEndian.PutUint16(b[:2], subsystemGUI)
		_, err = f.WriteAt(b[:2], off)
		return err
	default:
		return errors.New("unexpected executable subsystem")
	}
}

func agentLoaded() bool {
	name, _ := windows.UTF16PtrFromString(agentMutex)
	h, err := windows.OpenMutex(windows.SYNCHRONIZE, false, name)
	if err != nil {
		return false
	}
	windows.CloseHandle(h)
	return true
}

func agentPID() string {
	data, err := os.ReadFile(agentPIDPath())
	if err != nil {
		return ""
	}
	pid, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 32)
	if err != nil || !isAgentProcess(uint32(pid)) {
		return ""
	}
	return strconv.FormatUint(pid, 10)
}

// processImage returns the executable path of a running process, or "".
func processImage(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var code uint32
	if windows.GetExitCodeProcess(h, &code) != nil || code != stillActive {
		return ""
	}
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// isAgentProcess reports whether pid runs the installed binary. The paths are compared as
// files too: the same file can be reached by another path (8.3 names, links, or the
// redirected AppData of a packaged app that started it).
func isAgentProcess(pid uint32) bool {
	img := processImage(pid)
	if img == "" {
		return false
	}
	if strings.EqualFold(img, installedBin()) {
		return true
	}
	a, err := os.Stat(img)
	if err != nil {
		return false
	}
	b, err := os.Stat(installedBin())
	return err == nil && os.SameFile(a, b)
}

// agentProcesses lists the running copies of the installed binary (the supervisor and its
// child), except this process.
func agentProcesses() []uint32 {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	self := uint32(os.Getpid())
	var pids []uint32
	e := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if e.ProcessID != self && strings.EqualFold(windows.UTF16ToString(e.ExeFile[:]), appName+".exe") &&
			isAgentProcess(e.ProcessID) {
			pids = append(pids, e.ProcessID)
		}
	}
	return pids
}

func agentStart() error {
	if agentLoaded() {
		return nil
	}
	if !agentConfigured() {
		return fmt.Errorf("not installed (run: %s install)", appName)
	}
	if err := spawnAgent(); err != nil {
		return err
	}
	return waitForProxy()
}

func agentStop() error {
	for _, pid := range agentProcesses() {
		if h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid); err == nil {
			_ = windows.TerminateProcess(h, 1)
			windows.CloseHandle(h)
		}
	}
	for i := 0; i < 40 && (agentLoaded() || len(agentProcesses()) > 0); i++ {
		time.Sleep(125 * time.Millisecond)
	}
	if agentLoaded() {
		return errors.New("the agent did not stop")
	}
	_ = os.Remove(agentPIDPath())
	return nil
}

// agentRestart makes a running agent pick up changed services or a new WARP profile.
func agentRestart() error {
	if !agentLoaded() {
		return nil
	}
	if err := agentStop(); err != nil {
		return err
	}
	if err := spawnAgent(); err != nil {
		return err
	}
	return waitForProxy()
}

// spawnAgent starts the supervisor in the background. Where Windows allows it, it also
// leaves the job object of the terminal it was started from, so it outlives that terminal.
func spawnAgent() error {
	start := func(flags uint32) error {
		cmd := exec.Command(installedBin(), "_agent")
		cmd.Dir = appDir()
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: flags}
		if err := cmd.Start(); err != nil {
			return err
		}
		return cmd.Process.Release()
	}
	flags := uint32(windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS)
	if err := start(flags | windows.CREATE_BREAKAWAY_FROM_JOB); err == nil {
		return nil
	}
	return start(flags)
}

// cmdAgent is the supervisor the login entry starts. It keeps "run" going until it is
// stopped; only one runs per user session.
func cmdAgent() error {
	name, _ := windows.UTF16PtrFromString(agentMutex)
	m, err := windows.CreateMutex(nil, false, name)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		windows.CloseHandle(m)
		return nil
	}
	if err != nil {
		return err
	}
	defer windows.CloseHandle(m)

	// The child is killed when this process ends, as launchd stops the program when the
	// agent is unloaded.
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(job)
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return err
	}

	exe, err := os.Executable()
	if err != nil {
		return err
	}
	for {
		superviseOnce(exe, job)
		time.Sleep(restartDelay)
	}
}

func superviseOnce(exe string, job windows.Handle) {
	f, err := os.OpenFile(logPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	logger := log.New(f, "", log.LstdFlags)
	cmd := exec.Command(exe, "run")
	cmd.Dir = appDir()
	cmd.Stdout, cmd.Stderr = f, f
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	if err := cmd.Start(); err != nil {
		logger.Printf("cannot start %s run: %v", exe, err)
		return
	}
	if h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid)); err == nil {
		_ = windows.AssignProcessToJobObject(job, h)
		windows.CloseHandle(h)
	}
	_ = os.WriteFile(agentPIDPath(), []byte(strconv.Itoa(cmd.Process.Pid)+"\n"), 0o644)
	err = cmd.Wait()
	_ = os.Remove(agentPIDPath())
	logger.Printf("%s run exited (%v); starting it again in %s", appName, err, restartDelay)
}

func logsCommand() *exec.Cmd {
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"Get-Content -LiteralPath $env:SPLITWARP_LOG -Tail 50 -Wait")
	cmd.Env = append(os.Environ(), "SPLITWARP_LOG="+logPath())
	return cmd
}

// ---------------------------------------------------------------- system proxy (PAC) setting
//
// This is "Use setup script" under Settings > Network & internet > Proxy. Windows keeps one
// per user for all networks; browsers and most apps read it. It needs no admin rights.

var (
	wininet                 = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOption   = wininet.NewProc("InternetSetOptionW")
	procInternetQueryOption = wininet.NewProc("InternetQueryOptionW")
	procGlobalFree          = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalFree")
)

const (
	internetOptionRefresh              = 37
	internetOptionSettingsChanged      = 39
	internetOptionPerConnectionOption  = 75
	internetOptionProxySettingsChanged = 95

	perConnFlags         = 1
	perConnAutoconfigURL = 4
	perConnFlagsUI       = 10 // the flags as the user set them (Windows 7 and later)

	proxyTypeDirect       = 0x1
	proxyTypeAutoProxyURL = 0x4
)

// perConnOption is INTERNET_PER_CONN_OPTIONW. Its value is a union of a DWORD, a string
// pointer and a FILETIME; a uint64 gives it the C layout on both 32- and 64-bit Windows.
type perConnOption struct {
	option uint32
	value  uint64
}

// perConnOptionList is INTERNET_PER_CONN_OPTION_LISTW. A nil connection means the LAN
// settings, which Windows uses for every network except dial-up and VPN entries.
type perConnOptionList struct {
	size        uint32
	connection  *uint16
	optionCount uint32
	optionError uint32
	options     *perConnOption
}

func perConnOptions(set bool, opts []perConnOption) error {
	list := perConnOptionList{optionCount: uint32(len(opts)), options: &opts[0]}
	list.size = uint32(unsafe.Sizeof(list))
	size := list.size
	var r uintptr
	var err error
	if set {
		r, _, err = procInternetSetOption.Call(0, internetOptionPerConnectionOption, uintptr(unsafe.Pointer(&list)), uintptr(size))
	} else {
		r, _, err = procInternetQueryOption.Call(0, internetOptionPerConnectionOption, uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&size)))
	}
	if r == 0 {
		return err
	}
	return nil
}

// proxyFlags returns the current PROXY_TYPE_* flags.
func proxyFlags() (uint32, error) {
	opts := []perConnOption{{option: perConnFlagsUI}}
	if err := perConnOptions(false, opts); err != nil {
		opts[0] = perConnOption{option: perConnFlags}
		if err := perConnOptions(false, opts); err != nil {
			return 0, err
		}
	}
	return uint32(opts[0].value), nil
}

// currentPAC returns the setup script address and whether it is turned on.
func currentPAC() (url string, enabled bool, err error) {
	flags, err := proxyFlags()
	if err != nil {
		return "", false, err
	}
	opts := []perConnOption{{option: perConnAutoconfigURL}}
	if err := perConnOptions(false, opts); err != nil {
		return "", false, err
	}
	if p := *(**uint16)(unsafe.Pointer(&opts[0].value)); p != nil {
		url = windows.UTF16PtrToString(p)
		procGlobalFree.Call(uintptr(unsafe.Pointer(p)))
	}
	return url, flags&proxyTypeAutoProxyURL != 0, nil
}

// setPAC sets the setup script address and turns it on or off, keeping the other proxy
// settings, and tells running browsers and apps to read the settings again.
func setPAC(url string, on bool) error {
	flags, err := proxyFlags()
	if err != nil {
		return err
	}
	flags |= proxyTypeDirect
	if on {
		flags |= proxyTypeAutoProxyURL
	} else {
		flags &^= proxyTypeAutoProxyURL
	}
	u, err := windows.UTF16PtrFromString(url)
	if err != nil {
		return err
	}
	opts := []perConnOption{
		{option: perConnFlags, value: uint64(flags)},
		{option: perConnAutoconfigURL, value: uint64(uintptr(unsafe.Pointer(u)))},
	}
	err = perConnOptions(true, opts)
	runtime.KeepAlive(u)
	if err != nil {
		return err
	}
	for _, o := range []uintptr{internetOptionProxySettingsChanged, internetOptionSettingsChanged, internetOptionRefresh} {
		procInternetSetOption.Call(0, o, 0, 0)
	}
	return nil
}

// enablePAC points the system proxy setting at our PAC file. A new ?v= value makes
// browsers fetch the file again after services change.
func enablePAC() error {
	cur, on, err := currentPAC()
	if err != nil {
		return err
	}
	if on && cur != "" && !isOurPAC(cur) {
		fmt.Printf("  skipping the system proxy setting: it already uses another proxy config (%s)\n", cur)
		return nil
	}
	url := fmt.Sprintf("%s?v=%d", pacBaseURL, time.Now().Unix())
	if err := setPAC(url, true); err != nil {
		return err
	}
	if cur, on, err := currentPAC(); err != nil || !on || cur != url {
		return errors.New("the system proxy setting did not take effect")
	}
	return nil
}

// refreshPAC re-sets the PAC URL only where ours is active, so browsers reload it.
func refreshPAC() error {
	cur, on, err := currentPAC()
	if err != nil {
		return err
	}
	if on && isOurPAC(cur) {
		return enablePAC()
	}
	return nil
}

func disablePAC() error {
	cur, _, err := currentPAC()
	if err != nil {
		return err
	}
	if !isOurPAC(cur) {
		return nil
	}
	if err := setPAC("", false); err != nil {
		return err
	}
	if _, on, err := currentPAC(); err != nil || on {
		return errors.New("the system proxy setting did not turn off")
	}
	return nil
}

func pacStatus() []string {
	cur, on, err := currentPAC()
	state := "off"
	switch {
	case err != nil:
		state = "unknown (" + err.Error() + ")"
	case on && isOurPAC(cur):
		state = "on"
	case on:
		state = "other PAC: " + cur
	}
	return []string{fmt.Sprintf("  %-20s %s", "All networks", state)}
}
