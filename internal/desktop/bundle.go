package desktop

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fikrilal/agy-auth/internal/private"
)

// Bundle contains only the managed session files. Nil entries represent absence.
// Encryption is performed by the caller before this value is persisted.
type Bundle map[string][]byte

var sessionFiles = []string{"Network/Cookies", "Network/Cookies-journal", "Network/Cookies-wal", "Network/Cookies-shm", "Cookies", "Cookies-journal", "Cookies-wal", "Cookies-shm", "Local State", "Preferences", "app_storage.json", "credential-user-scope", ".updaterId"}
var sessionDirs = []string{"Local Storage", "Session Storage"}

func validBundlePath(name string) bool {
	if strings.Contains(name, "\\") || strings.Contains(name, ":") || strings.HasPrefix(name, "/") {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || strings.TrimRight(part, " .") != part {
			return false
		}
		base := strings.ToUpper(strings.SplitN(part, ".", 2)[0])
		if base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" || (len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '1' && base[3] <= '9') {
			return false
		}
	}
	clean := filepath.ToSlash(filepath.Clean(name))
	if clean != name || clean == "." {
		return false
	}
	for _, f := range sessionFiles {
		if name == f {
			return true
		}
	}
	for _, d := range sessionDirs {
		if strings.HasPrefix(name, d+"/") {
			return true
		}
	}
	return false
}

func (m *Manager) CaptureBundle() (Bundle, error) {
	if m.ConfigDir == "" {
		return nil, ErrNoProfile
	}
	if err := private.CheckPath(m.ConfigDir); err != nil {
		return nil, err
	}
	running, _, err := m.IsRunning()
	if err != nil {
		return nil, err
	}
	if running {
		return nil, ErrRunningProcess
	}
	result := Bundle{}
	read := func(rel string) error {
		path := filepath.Join(m.ConfigDir, filepath.FromSlash(rel))
		if err := private.CheckPath(path); err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("session path is not a regular file: %s", rel)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		result[rel] = data
		return nil
	}
	for _, name := range sessionFiles {
		if err := read(name); err != nil {
			return nil, err
		}
	}
	for _, dir := range sessionDirs {
		root := filepath.Join(m.ConfigDir, dir)
		if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
			continue
		}
		err := filepath.WalkDir(root, func(path string, e os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if e.Type()&os.ModeSymlink != 0 {
				return errors.New("session contains a symbolic link")
			}
			if e.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(m.ConfigDir, path)
			if err != nil {
				return err
			}
			return read(filepath.ToSlash(rel))
		})
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}

// ApplyBundle must run while Desktop is stopped. All names are checked before mutation.
func (m *Manager) ApplyBundle(bundle Bundle) error {
	if m.ConfigDir == "" {
		return ErrNoProfile
	}
	for _, name := range append(append([]string{}, sessionFiles...), sessionDirs...) {
		if err := private.CheckPath(filepath.Join(m.ConfigDir, filepath.FromSlash(name))); err != nil {
			return err
		}
	}
	for name := range bundle {
		if !validBundlePath(name) {
			return fmt.Errorf("invalid session path: %s", name)
		}
	}
	running, _, err := m.IsRunning()
	if err != nil {
		return err
	}
	if running {
		return ErrRunningProcess
	}
	for _, dir := range sessionDirs {
		target := filepath.Join(m.ConfigDir, dir)
		// Fixed managed children only; never accept deletion paths from a snapshot.
		absRoot, err := filepath.Abs(m.ConfigDir)
		if err != nil {
			return err
		}
		absTarget, err := filepath.Abs(target)
		if err != nil {
			return err
		}
		if filepath.Dir(absTarget) != absRoot {
			return errors.New("unsafe session directory")
		}
		if err := os.RemoveAll(absTarget); err != nil {
			return err
		}
	}
	for _, name := range sessionFiles {
		if _, ok := bundle[name]; !ok {
			if err := os.Remove(filepath.Join(m.ConfigDir, filepath.FromSlash(name))); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	for name, data := range bundle {
		if err := writeFileAtomic(filepath.Join(m.ConfigDir, filepath.FromSlash(name)), data, 0600); err != nil {
			return err
		}
	}
	return nil
}
