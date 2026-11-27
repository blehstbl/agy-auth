package desktop

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBundleValidationBeforeMutation(t *testing.T) {
	root := t.TempDir()
	m := NewManager(filepath.Join(root, "profile"), "unused", "")
	m.Ops = &ProcessOps{FindProcesses: func() ([]int, error) { return nil, nil }}
	if err := m.ApplyBundle(Bundle{"Network/Cookies": []byte("keep")}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"../escape", "/absolute", "Network/../../escape", "Local Storage/../escape", "C:/escape", "Local Storage\\escape", "Local Storage/.. /escape", "Local Storage/NUL", "Local Storage/COM1.log"} {
		if err := m.ApplyBundle(Bundle{name: []byte("bad")}); err == nil {
			t.Fatalf("accepted %s", name)
		}
		raw, _ := os.ReadFile(filepath.Join(m.ConfigDir, "Network", "Cookies"))
		if string(raw) != "keep" {
			t.Fatal("validation mutated session")
		}
	}
	m.Ops.FindProcesses = func() ([]int, error) { return []int{12345}, nil }
	if _, err := m.CaptureBundle(); err == nil {
		t.Fatal("captured running app")
	}
	if err := m.ApplyBundle(Bundle{}); err == nil {
		t.Fatal("restored running app")
	}
}
