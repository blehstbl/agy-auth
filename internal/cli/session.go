package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fikrilal/agy-auth/internal/agy"
	"github.com/fikrilal/agy-auth/internal/desktop"
	"github.com/fikrilal/agy-auth/internal/private"
	"github.com/fikrilal/agy-auth/internal/registry"
)

type savedState struct {
	SkipKeyring bool              `json:"skip_keyring,omitempty"`
	Binding     string            `json:"binding"`
	Version     int               `json:"version"`
	Files       map[string][]byte `json:"files"`
	Keyring     []byte            `json:"keyring"`
	Desktop     desktop.Bundle    `json:"desktop,omitempty"`
	HasDesktop  bool              `json:"has_desktop"`
	Restart     bool              `json:"restart"`
}

func (a *App) bundlePath(id string) string { return filepath.Join(a.Store.AccountsDir, id+".session") }
func (a *App) journalPath() string         { return filepath.Join(a.Store.Dir, "recovery.enc") }

// Locations are derived from configuration, never from the encrypted document.
func (a *App) locations() map[string]string {
	paths := map[string]string{"cli_token": a.Storage.FilePath, "desktop_token": a.Storage.DesktopFilePath, "settings": a.Storage.SettingsFile(), "cli_id": a.Storage.InstallationPath(), "registry": a.Store.Registry}
	if a.Desktop != nil && a.Desktop.DataDir != "" {
		paths["desktop_id"] = desktop.InstallationIDPath(a.Desktop.DataDir)
	}
	return paths
}

func (a *App) capture(includeDesktop bool) (*savedState, error) {
	state := &savedState{Binding: a.binding(), Version: 1, Files: map[string][]byte{}}
	for name, path := range a.locations() {
		if a.SeparateCLI && includeDesktop && (name == "cli_token" || name == "cli_id" || name == "settings") {
			continue
		}
		if path == "" {
			continue
		}
		if err := private.CheckPath(path); err != nil {
			return nil, err
		}
		data, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		state.Files[name] = data
	}
	raw, err := a.Storage.CaptureKeyring()
	if err != nil {
		return nil, fmt.Errorf("read shared credential: %w", err)
	}
	state.Keyring = raw
	if includeDesktop && a.Desktop != nil {
		bundle, err := a.Desktop.CaptureBundle()
		if err != nil {
			return nil, err
		}
		state.Desktop = bundle
		state.HasDesktop = true
	}
	return state, nil
}

func (a *App) saveState(path string, state *savedState) error {
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	enc, err := a.Store.Vault.Encode(raw)
	if err != nil {
		return err
	}
	return private.WriteFile(path, enc)
}
func (a *App) loadState(path string) (*savedState, error) {
	if err := private.CheckPath(path); err != nil {
		return nil, err
	}
	enc, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if !a.Store.Vault.IsEncrypted(enc) {
		return nil, errors.New("session file is not encrypted")
	}
	raw, err := a.Store.Vault.Decode(enc)
	if err != nil {
		return nil, err
	}
	var state savedState
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, err
	}
	if state.Binding != a.binding() {
		return nil, errors.New("session was captured with different storage paths; restore the original configuration")
	}
	if state.Version != 1 {
		return nil, errors.New("unsupported session version")
	}
	for name := range state.Files {
		if _, ok := a.locations()[name]; !ok {
			return nil, errors.New("unknown recovery location")
		}
	}
	return &state, nil
}

func (a *App) rollback(state *savedState) error {
	var errs []error
	if state.HasDesktop && a.Desktop != nil {
		if err := a.Desktop.ApplyBundle(state.Desktop); err != nil {
			errs = append(errs, err)
		}
	}
	for name, data := range state.Files {
		path := a.locations()[name]
		if path == "" {
			continue
		}
		if err := private.CheckPath(path); err != nil {
			errs = append(errs, err)
			continue
		}
		var err error
		if data == nil {
			err = os.Remove(path)
			if errors.Is(err, os.ErrNotExist) {
				err = nil
			}
		} else {
			err = private.WriteFile(path, data)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", name, err))
		}
	}
	if !state.SkipKeyring {
		if err := a.Storage.RestoreKeyring(state.Keyring); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func sameIdentity(x, y []byte) bool {
	a, err := agy.ParseTokenFile(x)
	if err != nil {
		return false
	}
	b, err := agy.ParseTokenFile(y)
	if err != nil {
		return false
	}
	if a.Subject() != "" && b.Subject() != "" {
		return a.Subject() == b.Subject() && a.AuthMethod == b.AuthMethod && a.ProjectID == b.ProjectID
	}
	return a.Fingerprint() != "" && a.Fingerprint() == b.Fingerprint()
}

func (a *App) liveToken(state *savedState, target string) ([]byte, error) {
	// Credential Manager is authoritative when available; fallback mirrors may
	// legitimately be stale after an official sign-in. Desktop metadata must match.
	candidates := [][]byte{state.Keyring, state.Files["cli_token"], state.Files["desktop_token"]}
	if state.HasDesktop {
		candidates = [][]byte{state.Keyring, state.Files["desktop_token"], state.Files["cli_token"]}
	}
	var chosen []byte
	for _, raw := range candidates {
		if len(raw) == 0 {
			continue
		}
		if _, err := agy.ParseTokenFile(raw); err != nil {
			if chosen != nil {
				continue
			}
			return nil, errors.New("active credential store is invalid; repair it through official Antigravity before capture")
		}
		if chosen == nil {
			chosen = raw
		} else if !sameIdentity(chosen, raw) {
			continue // A stale fallback must not override the authoritative credential.
		} else {
			current, _ := agy.ParseTokenFile(chosen)
			candidate, _ := agy.ParseTokenFile(raw)
			ce, cok := current.ExpiryTime()
			ne, nok := candidate.ExpiryTime()
			if nok && (!cok || ne.After(ce)) {
				chosen = raw
			}
		}
	}
	if chosen == nil {
		return nil, errors.New("no official Antigravity session found; sign in in the official app first")
	}
	token, _ := agy.ParseTokenFile(chosen)
	if state.HasDesktop && len(state.Desktop) > 0 {
		var doc map[string]any
		if raw := state.Desktop["app_storage.json"]; len(raw) > 0 {
			if err := json.Unmarshal(raw, &doc); err != nil {
				return nil, errors.New("invalid Desktop app storage")
			}
		}
		email, _ := doc["agy.onboarding.lastLoginUsername"].(string)
		if email == "" || token.Email() == "" || !strings.EqualFold(strings.TrimSpace(email), token.Email()) {
			return nil, errors.New("Desktop account identity could not be matched to the saved credential")
		}
	}
	return chosen, nil
}

func (a *App) add(alias, target string) (result error) {
	if alias != "" {
		if err := registry.ValidateAlias(alias); err != nil {
			return err
		}
	}
	if !a.SeparateCLI {
		if err := a.requireCLIStopped(); err != nil {
			return err
		}
	}
	wasRunning, err := a.stopDesktop()
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, a.restart(wasRunning)) }()
	state, err := a.capture(target != "cli")
	if err != nil {
		return err
	}
	raw, err := a.liveToken(state, target)
	if err != nil {
		return err
	}
	if target == "desktop" && len(state.Desktop) == 0 {
		return desktop.ErrNoProfile
	}
	account, err := registry.AccountFromRaw(raw)
	if err != nil {
		return err
	}
	reg, err := a.Store.Load()
	if err != nil {
		return err
	}
	if existing, err := reg.Match(raw); err != nil {
		return err
	} else if existing != nil {
		account.ID = existing.ID
	}
	if alias != "" {
		for _, existing := range reg.Accounts {
			if strings.EqualFold(existing.Alias, alias) && existing.ID != account.ID {
				return errors.New("alias is already used by another account")
			}
		}
	}
	if target == "cli" {
		state.HasDesktop = false
		state.Desktop = nil
	}
	delete(state.Files, "registry")
	if err := a.preserveDesktop(account.ID, state); err != nil {
		return err
	}
	if err := a.preserveCLI(account.ID, state); err != nil {
		return err
	}
	if err := a.saveState(a.bundlePath(account.ID), state); err != nil {
		return err
	}
	res, err := a.Store.Upsert(raw, alias, true)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "Saved %s.\n", res.Account.DisplayName())
	return nil
}

func (a *App) recover() (result error) {
	if err := a.requireCLIStopped(); err != nil {
		return err
	}
	state, err := a.loadState(a.journalPath())
	if err != nil {
		return err
	}
	_, err = a.stopDesktop()
	if err != nil {
		return err
	}
	if err := a.rollback(state); err != nil {
		return fmt.Errorf("recovery incomplete; journal retained: %w", err)
	}
	if err := os.Remove(a.journalPath()); err != nil {
		return err
	}
	fmt.Fprintln(a.Out, "Recovered the state from before the interrupted switch.")
	return a.restart(state.Restart)
}

func (a *App) switchTo(reg *registry.Registry, account *registry.Account, target string, relaunch ...bool) (result error) {
	mark := a.switchTimer()
	defer mark("total")
	if !a.SeparateCLI {
		if err := a.requireCLIStopped(); err != nil {
			return err
		}
	}
	if reg.Config != nil && reg.Config.SeparateCLI && target == "all" {
		if err := a.saveLiveCLI(reg); err != nil {
			return err
		}
	}
	incoming, err := a.loadState(a.bundlePath(account.ID))
	if err != nil {
		return fmt.Errorf("capture this account again with the offline switcher: %w", err)
	}
	raw, err := a.Store.LoadToken(account.ID)
	if err != nil {
		return err
	}
	tf, err := agy.ParseTokenFile(raw)
	if err != nil {
		return err
	}
	if tf.Expired(time.Now()) && !tf.HasRefreshToken() {
		return errors.New("stored session expired and has no refresh token; authenticate with official Antigravity")
	}
	if target != "cli" && a.Desktop != nil && desktop.HasProfile(a.Desktop.ConfigDir) && (!incoming.HasDesktop || len(incoming.Desktop) == 0) {
		return errors.New("selected account has no captured Desktop session; use --target cli or capture Desktop first")
	}
	mark("load saved session")
	_, err = a.stopDesktop()
	if err != nil {
		return err
	}
	mark("stop Desktop")
	restart := len(relaunch) > 0 && relaunch[0]
	defer func() {
		if restart {
			result = errors.Join(result, a.restart(true))
		}
	}()
	before, err := a.capture(target != "cli")
	if err != nil {
		return err
	}
	mark("capture current session")
	before.Restart = restart
	// Preserve the current official refresh result before restoring the incoming account.
	outgoingRaw, err := a.liveToken(before, target)
	if err != nil {
		return err
	}
	outgoing, err := reg.Match(outgoingRaw)
	if err != nil {
		return err
	}
	if outgoing == nil {
		return errors.New("current live account is not saved; run add before switching away")
	}
	outgoingState := *before
	outgoingState.Files = map[string][]byte{}
	for k, v := range before.Files {
		if k != "registry" {
			outgoingState.Files[k] = v
		}
	}
	if cliRaw := before.Files["cli_token"]; len(cliRaw) > 0 && !sameIdentity(outgoingRaw, cliRaw) {
		delete(outgoingState.Files, "cli_token")
		delete(outgoingState.Files, "cli_id")
		delete(outgoingState.Files, "settings")
	}
	if err := a.preserveDesktop(outgoing.ID, &outgoingState); err != nil {
		return err
	}
	if err := a.preserveCLI(outgoing.ID, &outgoingState); err != nil {
		return err
	}
	if err := a.saveState(a.bundlePath(outgoing.ID), &outgoingState); err != nil {
		return err
	}
	if err := a.Store.SaveToken(outgoing.ID, outgoingRaw); err != nil {
		return err
	}
	mark("save outgoing session")
	needsCLIChange := target == "all" && !bytes.Equal(outgoingRaw, before.Files["cli_token"])
	if outgoing.ID == account.ID && needsCLIChange {
		incoming.Desktop = before.Desktop
		incoming.HasDesktop = before.HasDesktop
		raw = outgoingRaw
		tf, _ = agy.ParseTokenFile(raw)
	}
	if outgoing.ID == account.ID && !needsCLIChange {
		if reg.Config != nil && reg.Config.SeparateCLI && target == "all" {
			reg.Config.CLIAccountID = account.ID
		}
		if reg.Active != account.ID {
			reg.Previous = reg.Active
			reg.Active = account.ID
		}
		if err := a.Store.Save(reg); err != nil {
			return err
		}
		fmt.Fprintln(a.Out, "Account is already active; saved its latest session.")
		return nil
	}
	if err := a.saveState(a.journalPath(), before); err != nil {
		return err
	}
	mark("write recovery journal")
	committed := false
	defer func() {
		if committed {
			return
		}
		if err := a.rollback(before); err != nil {
			restart = false
			result = errors.Join(result, fmt.Errorf("rollback incomplete; run recover: %w", err))
			return
		}
		if err := os.Remove(a.journalPath()); err != nil {
			result = errors.Join(result, err)
		}
	}()
	// The shared credential always changes; targets select the additional file stores.
	if err := a.Storage.RestoreKeyring(raw); err != nil {
		return err
	}
	mark("write shared credential")
	if !a.SeparateCLI {
		if err := private.WriteFile(a.Storage.FilePath, raw); err != nil {
			return err
		}
	}
	if a.Storage.DesktopFilePath != "" {
		if err := private.WriteFile(a.Storage.DesktopFilePath, raw); err != nil {
			return err
		}
	}
	if !a.SeparateCLI {
		if err := a.Storage.SyncSettings(tf.AuthMethod, tf.ProjectID, tf.Region); err != nil {
			return err
		}
	}
	if target != "desktop" && !a.SeparateCLI {
		if err := a.restoreID(incoming, "cli_id"); err != nil {
			return err
		}
	}
	mark("write token files and settings")
	if target != "cli" && a.Desktop != nil {
		if incoming.HasDesktop {
			if err := a.Desktop.ApplyBundle(incoming.Desktop); err != nil {
				return err
			}
		}
		if err := a.restoreID(incoming, "desktop_id"); err != nil {
			return err
		}
	}
	mark("restore Desktop session")
	if reg.Active != account.ID {
		reg.Previous = outgoing.ID
	}
	reg.Active = account.ID
	if reg.Config != nil && reg.Config.SeparateCLI && target == "all" {
		reg.Config.CLIAccountID = account.ID
	}
	for i := range reg.Accounts {
		if reg.Accounts[i].ID == account.ID {
			reg.Accounts[i].LastUsedAt = time.Now().UTC()
		}
	}
	if err := a.Store.Save(reg); err != nil {
		return err
	}
	if err := a.backupTransaction(before); err != nil {
		return err
	}
	if err := os.Remove(a.journalPath()); err != nil {
		return err
	}
	mark("commit registry and backup")
	committed = true
	fmt.Fprintf(a.Out, "Switched to %s. Official Antigravity will refresh the session when needed.\n", account.DisplayName())
	return nil
}

// A CLI-only operation must not erase a previously captured Desktop session.
func (a *App) preserveDesktop(id string, state *savedState) error {
	if state.HasDesktop {
		return nil
	}
	old, err := a.loadState(a.bundlePath(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	state.Desktop = old.Desktop
	state.HasDesktop = old.HasDesktop
	if data, ok := old.Files["desktop_id"]; ok {
		state.Files["desktop_id"] = data
	}
	return nil
}

func (a *App) restoreID(state *savedState, name string) error {
	data := state.Files[name]
	path := a.locations()[name]
	if path == "" {
		return nil
	}
	if err := private.CheckPath(path); err != nil {
		return err
	}
	if data == nil {
		err := os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return private.WriteFile(path, data)
}

func (a *App) backupTransaction(state *savedState) error {
	dir := filepath.Join(a.Store.Dir, "session-backups")
	if err := private.Dir(dir); err != nil {
		return err
	}
	path := filepath.Join(dir, time.Now().UTC().Format("20060102T150405.000000000")+".enc")
	if err := a.saveState(path, state); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var names []string
	for _, e := range entries {
		_, stampErr := time.Parse("20060102T150405.000000000", strings.TrimSuffix(e.Name(), ".enc"))
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".enc") && stampErr == nil {
			names = append(names, e.Name())
		}
	}
	for len(names) > 5 {
		if err := os.Remove(filepath.Join(dir, names[0])); err != nil {
			return err
		}
		names = names[1:]
	}
	return nil
}

func (a *App) requireCLIStopped() error {
	if a.CheckCLI != nil {
		return a.CheckCLI()
	}
	return agy.RequireCLIStopped()
}

func (a *App) binding() string {
	locations := a.locations()
	locations["keyring"] = a.Storage.Service + "/" + a.Storage.User
	locations["file_only"] = fmt.Sprint(a.Storage.NoKeyring)
	if a.Desktop != nil {
		locations["desktop_profile"] = a.Desktop.ConfigDir
	}
	raw, _ := json.Marshal(locations)
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func (a *App) switchTimer() func(string) {
	start := time.Now()
	last := start
	return func(label string) {
		now := time.Now()
		if a.Timings {
			elapsed := now.Sub(last)
			if label == "total" {
				elapsed = now.Sub(start)
			}
			fmt.Fprintf(a.Err, "timing: %s: %s\n", label, elapsed.Round(time.Millisecond))
		}
		last = now
	}
}

// Desktop-only capture must retain the account's previously captured CLI ID,
// without including or restoring the live CLI's independently selected ID.
func (a *App) preserveCLI(id string, state *savedState) error {
	if _, ok := state.Files["cli_id"]; ok {
		return nil
	}
	old, err := a.loadState(a.bundlePath(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if value, ok := old.Files["cli_id"]; ok {
		state.Files["cli_id"] = value
	}
	return nil
}
