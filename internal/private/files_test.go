package private

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUnchangedWritePreservesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data")
	if err := WriteFile(path, []byte("fake-data")); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(path, []byte("fake-data")); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("unchanged file was unnecessarily replaced")
	}
	if err := WriteFile(path, []byte("new-data")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "new-data" {
		t.Fatal("changed data not written")
	}
}
