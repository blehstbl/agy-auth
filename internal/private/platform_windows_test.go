//go:build windows

package private

import (
	"bytes"
	"golang.org/x/sys/windows"
	"path/filepath"
	"testing"
)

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
