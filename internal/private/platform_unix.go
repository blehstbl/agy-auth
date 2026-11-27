//go:build !windows

package private

import "os"

func Protect(path string, dir bool) error {
	mode := os.FileMode(0600)
	if dir {
		mode = 0700
	}
	return os.Chmod(path, mode)
}
func WrapKey(data []byte) ([]byte, error)   { return data, nil }
func UnwrapKey(data []byte) ([]byte, error) { return data, nil }
