//go:build windows

package desktop

import (
	"errors"
	"golang.org/x/sys/windows"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Windowless helpers cannot acknowledge taskkill's graceful window-close
// request. Stop them directly once no visible Antigravity window remains.
func stopBackgroundProcesses(m *Manager) (bool, error) {
	pids, err := m.RunningPIDs()
	if err != nil {
		return true, err
	}
	handled, err := stopWindowless(pids, visibleProcessWindow, func(pid int) error {
		p, err := os.FindProcess(pid)
		if err != nil {
			return err
		}
		return p.Kill()
	})
	if !handled || err != nil {
		return handled, err
	}
	deadline := time.Now().Add(time.Second)
	for {
		remaining, err := m.RunningPIDs()
		if err != nil {
			return true, err
		}
		if len(remaining) == 0 {
			return true, nil
		}
		if time.Now().After(deadline) {
			return true, ErrRunningProcess
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func stopWindowless(pids []int, visible func([]int) (bool, error), kill func(int) error) (bool, error) {
	shown, err := visible(pids)
	if err != nil {
		return true, err
	}
	if shown {
		return false, nil
	}
	var errs []error
	for _, pid := range pids {
		if err := kill(pid); err != nil && !errors.Is(err, os.ErrProcessDone) {
			errs = append(errs, err)
		}
	}
	return true, errors.Join(errs...)
}

func visibleProcessWindow(pids []int) (bool, error) {
	set := make(map[uint32]bool, len(pids))
	for _, pid := range pids {
		set[uint32(pid)] = true
	}
	shown := false
	callback := syscall.NewCallback(func(hwnd uintptr, _ uintptr) uintptr {
		var owner uint32
		_, err := windows.GetWindowThreadProcessId(windows.HWND(hwnd), &owner)
		if err == nil && set[owner] && windows.IsWindowVisible(windows.HWND(hwnd)) {
			shown = true
		}
		return 1
	})
	err := windows.EnumWindows(callback, nil)
	return shown, err
}

func detachSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		CreationFlags: 0x00000008, // DETACHED_PROCESS
	}
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := syscall.OpenProcess(syscall.PROCESS_QUERY_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(h)

	var exitCode uint32
	if err := syscall.GetExitCodeProcess(h, &exitCode); err != nil {
		return false
	}
	const stillActive = 259
	return exitCode == stillActive
}

func signalTerminate(pid int) error {
	if pid <= 0 {
		return nil
	}
	return exec.Command("taskkill", "/PID", strconv.Itoa(pid)).Run()
}

func signalKill(pid int) error {
	if pid <= 0 {
		return nil
	}
	if err := exec.Command("taskkill", "/F", "/T", "/PID", strconv.Itoa(pid)).Run(); err == nil {
		return nil
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return nil
	}
	return proc.Kill()
}

// Scan executable paths so orphaned embedded language servers also block restore.
func findWindowsProcesses(binPath string) ([]int, error) {
	if binPath == "" {
		binPath = DefaultBinaryPath()
	}
	binPath = filepath.Clean(binPath)
	install := strings.ToLower(filepath.Dir(binPath)) + string(filepath.Separator)
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	e := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	var mains, helpers []int
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		name := strings.ToLower(windows.UTF16ToString(e.ExeFile[:]))
		if e.ProcessID == uint32(os.Getpid()) {
			continue
		}
		relevant := strings.EqualFold(name, filepath.Base(binPath)) || strings.Contains(name, "language_server")
		if !relevant {
			continue
		}
		h, openErr := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, e.ProcessID)
		if openErr != nil {
			if errors.Is(openErr, windows.ERROR_INVALID_PARAMETER) {
				continue
			}
			if strings.EqualFold(name, filepath.Base(binPath)) {
				return nil, openErr
			}
			continue
		}
		buf := make([]uint16, 32768)
		n := uint32(len(buf))
		queryErr := windows.QueryFullProcessImageName(h, 0, &buf[0], &n)
		windows.CloseHandle(h)
		if queryErr != nil {
			return nil, queryErr
		}
		exe := strings.ToLower(windows.UTF16ToString(buf[:n]))
		if !strings.HasPrefix(exe, install) {
			continue
		}
		if strings.EqualFold(exe, binPath) && e.ParentProcessID != 0 {
			// The main process normally has a parent outside this executable image.
			mains = append(mains, int(e.ProcessID))
		} else {
			helpers = append(helpers, int(e.ProcessID))
		}
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil, err
	}
	return append(mains, helpers...), nil
}
