//go:build windows

package desktop

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestWindowlessShutdownPolicy(t *testing.T) {
	for _, shown := range []bool{true, false} {
		kills := 0
		handled, err := stopWindowless([]int{1, 2}, func([]int) (bool, error) { return shown, nil }, func(int) error { kills++; return nil })
		if err != nil || handled == shown {
			t.Fatal("incorrect shutdown policy")
		}
		if shown && kills != 0 {
			t.Fatal("visible app was forcibly terminated")
		}
		if !shown && kills != 2 {
			t.Fatal("windowless helpers were not stopped")
		}
	}
	handled, err := stopWindowless([]int{1}, func([]int) (bool, error) { return false, errors.New("enumeration failed") }, func(int) error { t.Fatal("kill after enumeration failure"); return nil })
	if !handled || err == nil {
		t.Fatal("window enumeration error was ignored")
	}
}

func TestWindowlessProcessHelper(t *testing.T) {
	if os.Getenv("AGY_TEST_WINDOWLESS") != "1" {
		return
	}
	time.Sleep(time.Hour)
}

func TestWindowlessHelperDoesNotWaitForGraceTimeout(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(executable, "-test.run=^TestWindowlessProcessHelper$")
	child.Env = append(os.Environ(), "AGY_TEST_WINDOWLESS=1")
	child.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x08000000}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	manager := NewManager(t.TempDir(), "test-only.exe", "")
	manager.Ops = &ProcessOps{FindProcesses: func() ([]int, error) {
		if isProcessAlive(child.Process.Pid) {
			return []int{child.Process.Pid}, nil
		}
		return nil, nil
	}}
	start := time.Now()
	if err := manager.Terminate(child.Process.Pid, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed >= 2*time.Second {
		t.Fatalf("windowless shutdown waited %s", elapsed)
	}
	if isProcessAlive(child.Process.Pid) {
		t.Fatal("test child still running")
	}
}
