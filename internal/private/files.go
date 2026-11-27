// Package private provides atomic, user-private local file storage.
package private

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

func Dir(path string) error {
	if err := CheckPath(path); err != nil {
		return err
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	return Protect(path, true)
}

func WriteFile(path string, data []byte) error {
	if err := CheckPath(path); err != nil {
		return err
	}
	if err := Dir(filepath.Dir(path)); err != nil {
		return err
	}
	if existing, err := os.ReadFile(path); err == nil && bytes.Equal(existing, data) {
		return Protect(path, false)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".agy-private-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err = Protect(name, false); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(name, path)
}

// CheckPath rejects links in existing path components before handling secrets.
func CheckPath(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	for {
		info, err := os.Lstat(abs)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing linked storage path: %s", abs)
		}
		parent := filepath.Dir(abs)
		if parent == abs {
			return nil
		}
		abs = parent
	}
}
