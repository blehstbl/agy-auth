//go:build windows

package private

import (
	"bytes"
	"fmt"
	"golang.org/x/sys/windows"
	"unsafe"
)

var keyPrefix = []byte("agy-dpapi:v1:")

func Protect(path string, dir bool) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	flags := ""
	if dir {
		flags = "OICI"
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;" + flags + ";FA;;;" + user.User.Sid.String() + ")(A;" + flags + ";FA;;;SY)")
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	// Reapplying an identical inheritable DACL walks descendants on Windows.
	// The shared .gemini directory can contain thousands of unrelated files.
	// Re-read the current ACL each time so externally weakened access is repaired.
	if current, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION); err == nil {
		control, _, controlErr := current.Control()
		existing, _, aclErr := current.DACL()
		if controlErr == nil && aclErr == nil && control&windows.SE_DACL_PROTECTED != 0 && sameACL(existing, acl) {
			return nil
		}
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

func sameACL(a, b *windows.ACL) bool {
	if a == nil || b == nil || a.AceCount != b.AceCount {
		return false
	}
	for i := uint32(0); i < uint32(a.AceCount); i++ {
		var x, y *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(a, i, &x) != nil || windows.GetAce(b, i, &y) != nil {
			return false
		}
		if x.Header.AceSize != y.Header.AceSize {
			return false
		}
		if !bytes.Equal(unsafe.Slice((*byte)(unsafe.Pointer(x)), int(x.Header.AceSize)), unsafe.Slice((*byte)(unsafe.Pointer(y)), int(y.Header.AceSize))) {
			return false
		}
	}
	return true
}

func blob(data []byte) windows.DataBlob {
	b := windows.DataBlob{Size: uint32(len(data))}
	if len(data) > 0 {
		b.Data = &data[0]
	}
	return b
}

func WrapKey(data []byte) ([]byte, error) {
	in := blob(data)
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append(append([]byte{}, keyPrefix...), unsafe.Slice(out.Data, out.Size)...), nil
}

func UnwrapKey(data []byte) ([]byte, error) {
	if !bytes.HasPrefix(data, keyPrefix) {
		return data, nil
	}
	in := blob(data[len(keyPrefix):])
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, fmt.Errorf("unlock encryption key for this Windows user: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte{}, unsafe.Slice(out.Data, out.Size)...), nil
}
