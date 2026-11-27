//go:build windows

package private

import (
	"bytes"
	"golang.org/x/sys/windows"
	"path/filepath"
	"testing"
)

func TestProtectRepairsWeakenedDirectoryACL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private")
	if err := Dir(path); err != nil {
		t.Fatal(err)
	}
	original, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	expected, _, err := original.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if !sameACL(expected, expected) {
		t.Fatal("identical ACL did not match")
	}
	weak, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	weakACL, _, err := weak.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if sameACL(weakACL, expected) {
		t.Fatal("broader permissions matched private ACL")
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, weakACL, nil); err != nil {
		t.Fatal(err)
	}
	if err := Protect(path, true); err != nil {
		t.Fatal(err)
	}
	repaired, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	repairedACL, _, err := repaired.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if !sameACL(repairedACL, expected) {
		t.Fatal("weakened ACL was not repaired")
	}
}

func TestPrivateACLAndDPAPIRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault", "key")
	if err := WriteFile(path, []byte("test")); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal("DACL inherits access")
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if acl.AceCount != 2 {
		t.Fatalf("unexpected access entries: %d", acl.AceCount)
	}
	raw := []byte("encryption-key-test")
	enc, err := WrapKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(enc, raw) {
		t.Fatal("key not wrapped")
	}
	plain, err := UnwrapKey(enc)
	if err != nil || !bytes.Equal(raw, plain) {
		t.Fatal("DPAPI round trip failed")
	}
	enc[len(enc)-1] ^= 1
	if _, err := UnwrapKey(enc); err == nil {
		t.Fatal("corrupt key accepted")
	}
}
