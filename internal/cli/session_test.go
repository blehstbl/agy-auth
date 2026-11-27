package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fikrilal/agy-auth/internal/agy"
	"github.com/fikrilal/agy-auth/internal/desktop"
	"github.com/fikrilal/agy-auth/internal/private"
	"github.com/fikrilal/agy-auth/internal/registry"
)

func testApp(t *testing.T) *App {
	t.Helper()
	root := t.TempDir()
	store := registry.NewStore(filepath.Join(root, "store"))
	storage := &agy.Storage{NoKeyring: true, FilePath: filepath.Join(root, "cli", "token"), DesktopFilePath: filepath.Join(root, "desktop-token"), SettingsPath: filepath.Join(root, "cli", "settings.json")}
	storage.Backup = store.Backups
	desk := desktop.NewManager(filepath.Join(root, "desktop"), "fake.exe", "")
	desk.DataDir = filepath.Join(root, "data")
	desk.Ops = &desktop.ProcessOps{FindProcesses: func() ([]int, error) { return nil, nil }}
	return &App{In: bytes.NewBuffer(nil), Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, Store: store, Storage: storage, Desktop: desk, CheckCLI: func() error { return nil }}
}

func token(t *testing.T, name, access string) []byte {
	t.Helper()
	claims, _ := json.Marshal(map[string]string{"sub": name, "email": name + "@example.com"})
	raw, _ := json.Marshal(map[string]any{"token": map[string]string{"access_token": access, "refresh_token": "refresh-" + name, "expiry": time.Now().Add(-time.Hour).Format(time.RFC3339)}, "id_token": "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".sig", "auth_method": "consumer", "unknown_future_field": "preserved"})
	return raw
}
func live(t *testing.T, a *App, name, access string) {
	t.Helper()
	raw := token(t, name, access)
	for _, path := range []string{a.Storage.FilePath, a.Storage.DesktopFilePath} {
		if err := private.WriteFile(path, raw); err != nil {
			t.Fatal(err)
		}
	}
	bundle := desktop.Bundle{"Network/Cookies": []byte("cookie-" + name), "Local State": []byte("key-" + name), "app_storage.json": []byte(`{"agy.onboarding.lastLoginUsername":"` + name + `@example.com"}`), "Local Storage/leveldb/000001.log": []byte("local-" + name), ".updaterId": []byte("official-" + name)}
	if err := a.Desktop.ApplyBundle(bundle); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"cli_id", "desktop_id"} {
		if err := private.WriteFile(a.locations()[key], []byte("id-"+name)); err != nil {
			t.Fatal(err)
		}
	}
}
func command(t *testing.T, a *App, args ...string) {
	t.Helper()
	if code := a.Run(args); code != 0 {
		t.Fatalf("%v: %s", args, a.Err.(*bytes.Buffer).String())
	}
}

func TestOfflineLifecyclePreservesRefreshedSessions(t *testing.T) {
	a := testApp(t)
	live(t, a, "first", "initial")
	command(t, a, "add", "--alias", "personal")
	live(t, a, "second", "second-access")
	command(t, a, "add", "--alias", "work")
	command(t, a, "switch", "personal")
	got, _ := os.ReadFile(filepath.Join(a.Desktop.ConfigDir, "Network", "Cookies"))
	if string(got) != "cookie-first" {
		t.Fatal("Desktop cookies did not switch")
	}
	// Simulate refresh performed exclusively by the official app.
	live(t, a, "first", "officially-refreshed")
	command(t, a, "switch", "work")
	command(t, a, "switch", "-")
	got, _ = os.ReadFile(a.Storage.FilePath)
	if !bytes.Contains(got, []byte("officially-refreshed")) {
		t.Fatal("latest official refresh was lost")
	}
	reg, _ := a.Store.Load()
	acc, _ := resolve(reg, "personal")
	enc, _ := os.ReadFile(a.bundlePath(acc.ID))
	if !a.Store.Vault.IsEncrypted(enc) || bytes.Contains(enc, []byte("cookie-first")) {
		t.Fatal("session is not encrypted")
	}
	if _, err := os.Stat(a.journalPath()); !os.IsNotExist(err) {
		t.Fatal("completed operation retained journal")
	}
	command(t, a, "list", "--json")
	if bytes.Contains(a.Out.(*bytes.Buffer).Bytes(), []byte("refresh-first")) {
		t.Fatal("token leaked to output")
	}
	command(t, a, "remove", "work")
	reg, _ = a.Store.Load()
	if len(reg.Accounts) != 1 {
		t.Fatal("remove failed")
	}
}

func TestFailedSwitchRollsBackEveryStore(t *testing.T) {
	a := testApp(t)
	live(t, a, "first", "one")
	command(t, a, "add", "--alias", "first")
	live(t, a, "second", "two")
	command(t, a, "add", "--alias", "second")
	before, err := a.capture(true)
	if err != nil {
		t.Fatal(err)
	}
	reg, _ := a.Store.Load()
	acc, _ := resolve(reg, "first")
	bad, err := a.loadState(a.bundlePath(acc.ID))
	if err != nil {
		t.Fatal(err)
	}
	bad.Desktop["../escape"] = []byte("bad")
	if err := a.saveState(a.bundlePath(acc.ID), bad); err != nil {
		t.Fatal(err)
	}
	if err := a.switchTo(reg, acc, "all"); err == nil {
		t.Fatal("invalid bundle should fail")
	}
	after, err := a.capture(true)
	if err != nil {
		t.Fatal(err)
	}
	x, _ := json.Marshal(before)
	y, _ := json.Marshal(after)
	if !bytes.Equal(x, y) {
		t.Fatal("failed switch did not restore exact original state")
	}
	if _, err := os.Stat(a.journalPath()); !os.IsNotExist(err) {
		t.Fatal("successful rollback retained journal")
	}
}

func TestInterruptedSwitchRecoveryAndLock(t *testing.T) {
	a := testApp(t)
	live(t, a, "first", "one")
	command(t, a, "add", "--alias", "first")
	before, err := a.capture(true)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.saveState(a.journalPath(), before); err != nil {
		t.Fatal(err)
	}
	live(t, a, "second", "two")
	if a.Run([]string{"switch", "first"}) == 0 {
		t.Fatal("pending recovery must block commands")
	}
	command(t, a, "recover")
	after, err := a.capture(true)
	if err != nil {
		t.Fatal(err)
	}
	x, _ := json.Marshal(before)
	y, _ := json.Marshal(after)
	if !bytes.Equal(x, y) {
		t.Fatal("recovery failed")
	}
	unlock, err := private.Lock(filepath.Join(a.Store.Dir, "operation.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if a.Run([]string{"add"}) == 0 {
		t.Fatal("concurrent mutation was allowed")
	}
}

func TestCaptureRejectsMismatchedIdentityAndRemovedCommands(t *testing.T) {
	a := testApp(t)
	live(t, a, "first", "one")
	if err := private.WriteFile(a.Storage.DesktopFilePath, token(t, "second", "two")); err != nil {
		t.Fatal(err)
	}
	if err := a.add("bad", "all"); err == nil {
		t.Fatal("mismatched credentials accepted")
	}
	for _, cmd := range []string{"login", "usage", "rotate", "export", "update"} {
		if a.Run([]string{cmd}) == 0 {
			t.Fatalf("removed command %s is available", cmd)
		}
	}
}

func TestDesktopCaptureWithoutCLIAndAutomaticRestart(t *testing.T) {
	a := testApp(t)
	live(t, a, "first", "one")
	if err := os.Remove(a.Storage.FilePath); err != nil {
		t.Fatal(err)
	}
	running := true
	stops, starts := 0, 0
	a.Desktop.Ops = &desktop.ProcessOps{
		FindProcesses: func() ([]int, error) {
			if running {
				return []int{99}, nil
			}
			return nil, nil
		},
		KillProcess:  func(int) error { running = false; stops++; return nil },
		StartProcess: func(string) error { running = true; starts++; return nil },
	}
	if err := a.add("desktop", "desktop"); err != nil {
		t.Fatal(err)
	}
	if stops != 1 || starts != 1 || !running {
		t.Fatal("Desktop was not stopped and restarted")
	}
	reg, _ := a.Store.Load()
	if len(reg.Accounts) != 1 {
		t.Fatal("Desktop-only account was not captured")
	}
}

func TestRecoveryRetainsJournalOnWriteFailureAndRejectsDifferentPaths(t *testing.T) {
	a := testApp(t)
	live(t, a, "first", "one")
	command(t, a, "add", "--alias", "first")
	before, err := a.capture(true)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.saveState(a.journalPath(), before); err != nil {
		t.Fatal(err)
	}
	original := a.Storage.FilePath
	a.Storage.FilePath = filepath.Join(t.TempDir(), "other")
	if err := a.recover(); err == nil {
		t.Fatal("recovery accepted different paths")
	}
	a.Storage.FilePath = original
	if err := os.Remove(original); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(original, 0700); err != nil {
		t.Fatal(err)
	}
	if err := a.recover(); err == nil {
		t.Fatal("recovery should fail on blocked target")
	}
	if _, err := os.Stat(a.journalPath()); err != nil {
		t.Fatal("failed recovery lost journal")
	}
	if err := os.Remove(original); err != nil {
		t.Fatal(err)
	}
	command(t, a, "recover")
	raw, err := os.ReadFile(original)
	if err != nil || !bytes.Equal(raw, before.Files["cli_token"]) {
		t.Fatal("retry did not recover original token")
	}
}

func TestStaleMirrorDoesNotOverrideOfficialDesktopSession(t *testing.T) {
	a := testApp(t)
	live(t, a, "first", "one")
	if err := private.WriteFile(a.Storage.FilePath, token(t, "stale", "old")); err != nil {
		t.Fatal(err)
	}
	command(t, a, "add", "--alias", "first")
	reg, _ := a.Store.Load()
	if reg.Accounts[0].Email != "first@example.com" {
		t.Fatal("stale CLI mirror overrode Desktop session")
	}
}

func TestCLICapturePreservesExistingDesktopSnapshot(t *testing.T) {
	a := testApp(t)
	live(t, a, "first", "one")
	command(t, a, "add", "--alias", "first")
	command(t, a, "add", "--target", "cli")
	reg, _ := a.Store.Load()
	acc, _ := resolve(reg, "first")
	state, err := a.loadState(a.bundlePath(acc.ID))
	if err != nil {
		t.Fatal(err)
	}
	if !state.HasDesktop || string(state.Desktop["Network/Cookies"]) != "cookie-first" {
		t.Fatal("CLI capture erased Desktop session")
	}
	live(t, a, "second", "two")
	command(t, a, "add", "--alias", "second")
	command(t, a, "switch", "first", "--target", "cli")
	reg, _ = a.Store.Load()
	second, _ := resolve(reg, "second")
	state, err = a.loadState(a.bundlePath(second.ID))
	if err != nil {
		t.Fatal(err)
	}
	if !state.HasDesktop {
		t.Fatal("CLI switch erased saved Desktop session")
	}
}

func TestCLIOnlyWithoutDesktop(t *testing.T) {
	a := testApp(t)
	a.Desktop = nil
	a.Storage.DesktopFilePath = ""
	for _, name := range []string{"first", "second"} {
		if err := private.WriteFile(a.Storage.FilePath, token(t, name, "access")); err != nil {
			t.Fatal(err)
		}
		command(t, a, "add", "--alias", name, "--target", "cli")
		command(t, a, "add", "--target", "cli")
	}
	command(t, a, "switch", "first", "--target", "cli")
	command(t, a, "switch", "second", "--target", "cli")
}

func TestSwitchLaunchIsExplicit(t *testing.T) {
	for _, initiallyRunning := range []bool{false, true} {
		for _, requested := range []bool{false, true} {
			t.Run(fmt.Sprintf("running=%v/relaunch=%v", initiallyRunning, requested), func(t *testing.T) {
				a := testApp(t)
				live(t, a, "first", "one")
				command(t, a, "add", "--alias", "first")
				live(t, a, "second", "two")
				command(t, a, "add", "--alias", "second")
				running := initiallyRunning
				starts, stops := 0, 0
				a.Desktop.Ops = &desktop.ProcessOps{
					FindProcesses: func() ([]int, error) {
						if running {
							return []int{99}, nil
						}
						return nil, nil
					},
					KillProcess:  func(int) error { running = false; stops++; return nil },
					StartProcess: func(string) error { running = true; starts++; return nil },
				}
				args := []string{"switch", "first"}
				if requested {
					args = append(args, "--relaunch")
				}
				command(t, a, args...)
				if running != requested {
					t.Fatal("launch policy was not honored")
				}
				wantStarts := 0
				if requested {
					wantStarts = 1
				}
				if starts != wantStarts {
					t.Fatal("unexpected launch count")
				}
				if initiallyRunning && stops != 1 {
					t.Fatal("running Desktop was not stopped")
				}
				entries, err := os.ReadDir(filepath.Join(a.Store.Dir, "session-backups"))
				if err != nil {
					t.Fatal(err)
				}
				state, err := a.loadState(filepath.Join(a.Store.Dir, "session-backups", entries[0].Name()))
				if err != nil {
					t.Fatal(err)
				}
				if state.Restart != requested {
					t.Fatal("journal did not record requested launch policy")
				}
			})
		}
	}
}

func TestSwitchTimingDiagnosticsDoNotExposeCredentials(t *testing.T) {
	a := testApp(t)
	live(t, a, "first", "secret-test-access")
	command(t, a, "add", "--alias", "first")
	live(t, a, "second", "other-test-access")
	command(t, a, "add", "--alias", "second")
	command(t, a, "switch", "first", "--timings")
	output := a.Err.(*bytes.Buffer).String()
	for _, stage := range []string{"load saved session", "capture current session", "write shared credential", "commit registry and backup", "total"} {
		if !strings.Contains(output, stage) {
			t.Fatal("missing timing stage " + stage)
		}
	}
	for _, secret := range []string{"secret-test-access", "other-test-access", "refresh-first", "refresh-second"} {
		if strings.Contains(output, secret) {
			t.Fatal("timing output leaked a credential")
		}
	}
}

func TestSeparateCLIAccountSurvivesDesktopSwitchAndRollback(t *testing.T) {
	a := testApp(t)
	live(t, a, "ultra", "ultra-access")
	command(t, a, "add", "--alias", "ultra")
	live(t, a, "pro", "pro-access")
	command(t, a, "add", "--alias", "pro")
	command(t, a, "cli-account", "pro")
	originalCLI, err := os.ReadFile(a.Storage.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	originalID, err := os.ReadFile(a.locations()["cli_id"])
	if err != nil {
		t.Fatal(err)
	}
	// A separately authenticated CLI may be running during a Desktop switch.
	a.CheckCLI = func() error { return errors.New("CLI is running") }
	command(t, a, "switch", "ultra")
	cli, err := os.ReadFile(a.Storage.FilePath)
	if err != nil || !bytes.Equal(cli, originalCLI) {
		t.Fatal("Desktop switch changed CLI credentials")
	}
	id, err := os.ReadFile(a.locations()["cli_id"])
	if err != nil || !bytes.Equal(id, originalID) {
		t.Fatal("Desktop switch changed CLI installation ID")
	}
	desktopToken, err := os.ReadFile(a.Storage.DesktopFilePath)
	if err != nil || !bytes.Contains(desktopToken, []byte("ultra-access")) {
		t.Fatal("Desktop did not switch to Ultra")
	}
	before, err := a.capture(true)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"cli_token", "cli_id", "settings"} {
		if _, ok := before.Files[name]; ok {
			t.Fatal("Desktop rollback includes CLI state")
		}
	}
	refreshed := token(t, "pro", "official-cli-refreshed")
	if err := private.WriteFile(a.Storage.FilePath, refreshed); err != nil {
		t.Fatal(err)
	}
	if err := a.rollback(before); err != nil {
		t.Fatal(err)
	}
	cli, err = os.ReadFile(a.Storage.FilePath)
	if err != nil || !bytes.Equal(cli, refreshed) {
		t.Fatal("Desktop rollback overwrote concurrent CLI refresh")
	}
	if a.Run([]string{"switch", "pro", "--target", "all"}) == 0 {
		t.Fatal("combined switch ignored the running CLI")
	}
}

func TestExplicitCLIAndCombinedSwitches(t *testing.T) {
	a := testApp(t)
	live(t, a, "ultra", "ultra-access")
	command(t, a, "add", "--alias", "ultra")
	live(t, a, "pro", "pro-access")
	command(t, a, "add", "--alias", "pro")
	command(t, a, "cli-account", "pro")
	command(t, a, "switch", "ultra")
	// Desktop is already Ultra, but --with-cli must still change the Pro CLI.
	command(t, a, "switch", "ultra", "--with-cli")
	id, err := os.ReadFile(a.locations()["cli_id"])
	if err != nil || string(id) != "id-ultra" {
		t.Fatal("combined switch restored the other account's CLI ID")
	}
	cli, err := os.ReadFile(a.Storage.FilePath)
	if err != nil || !bytes.Contains(cli, []byte("ultra-access")) {
		t.Fatal("combined same-Desktop switch did not update CLI")
	}
	stale := token(t, "ultra", "stale-access")
	var staleDocument map[string]any
	if err := json.Unmarshal(stale, &staleDocument); err != nil {
		t.Fatal(err)
	}
	staleDocument["token"].(map[string]any)["expiry"] = "2000-01-01T00:00:00Z"
	stale, _ = json.Marshal(staleDocument)
	if err := private.WriteFile(a.Storage.FilePath, stale); err != nil {
		t.Fatal(err)
	}
	command(t, a, "switch", "ultra", "--with-cli")
	refreshedCLI, err := os.ReadFile(a.Storage.FilePath)
	if err != nil || !bytes.Contains(refreshedCLI, []byte("ultra-access")) {
		t.Fatal("combined switch retained stale CLI credentials for the same identity")
	}
	command(t, a, "switch", "pro", "--target", "cli")
	cli, err = os.ReadFile(a.Storage.FilePath)
	if err != nil || !bytes.Contains(cli, []byte("pro-access")) {
		t.Fatal("CLI-only switch failed")
	}
	desk, err := os.ReadFile(a.Storage.DesktopFilePath)
	if err != nil || !bytes.Contains(desk, []byte("ultra-access")) {
		t.Fatal("CLI-only switch modified Desktop credentials")
	}
	cookies, err := os.ReadFile(filepath.Join(a.Desktop.ConfigDir, "Network", "Cookies"))
	if err != nil || string(cookies) != "cookie-ultra" {
		t.Fatal("CLI-only switch modified Desktop profile")
	}
	command(t, a, "switch", "pro", "--with-cli")
	desk, err = os.ReadFile(a.Storage.DesktopFilePath)
	if err != nil || !bytes.Contains(desk, []byte("pro-access")) {
		t.Fatal("combined switch failed")
	}
	reg, err := a.Store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if reg.Config.CLIAccountID != reg.Active {
		t.Fatal("CLI selection metadata was not updated")
	}
}

func TestCLISetupRecoverySkipsOSCredential(t *testing.T) {
	// With no files or Desktop in this state, recovery must never call Storage.
	app := &App{}
	if err := app.rollback(&savedState{SkipKeyring: true}); err != nil {
		t.Fatal(err)
	}
}
