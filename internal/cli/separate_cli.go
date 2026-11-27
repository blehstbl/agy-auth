package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/fikrilal/agy-auth/internal/agy"
	"github.com/fikrilal/agy-auth/internal/private"
	"github.com/fikrilal/agy-auth/internal/registry"
)

// configureSeparateCLI changes only the CLI file store. The official CLI must
// be launched with its own force-file option; Desktop keeps the OS credential.
func (a *App) configureSeparateCLI(reg *registry.Registry, account *registry.Account) (result error) {
	if err := a.requireCLIStopped(); err != nil {
		return err
	}
	if err := a.saveLiveCLI(reg); err != nil {
		return err
	}
	raw, err := a.Store.LoadToken(account.ID)
	if err != nil {
		return err
	}
	tf, err := agy.ParseTokenFile(raw)
	if err != nil {
		return err
	}
	before := &savedState{Version: 1, Binding: a.binding(), Files: map[string][]byte{}, SkipKeyring: true}
	for _, name := range []string{"cli_token", "cli_id", "settings", "registry"} {
		path := a.locations()[name]
		if err := private.CheckPath(path); err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		before.Files[name] = data
	}
	if candidate := before.Files["cli_token"]; sameIdentity(raw, candidate) {
		current, _ := agy.ParseTokenFile(candidate)
		oldExpiry, oldOK := tf.ExpiryTime()
		newExpiry, newOK := current.ExpiryTime()
		if newOK && (!oldOK || newExpiry.After(oldExpiry)) {
			raw = candidate
			tf = current
		}
	}
	if err := a.saveState(a.journalPath(), before); err != nil {
		return err
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		if err := a.rollback(before); err != nil {
			result = errors.Join(result, fmt.Errorf("CLI setup rollback incomplete; run recover: %w", err))
			return
		}
		if err := os.Remove(a.journalPath()); err != nil {
			result = errors.Join(result, err)
		}
	}()
	if err := private.WriteFile(a.Storage.FilePath, raw); err != nil {
		return err
	}
	if err := a.Storage.SyncSettings(tf.AuthMethod, tf.ProjectID, tf.Region); err != nil {
		return err
	}
	if saved, err := a.loadState(a.bundlePath(account.ID)); err == nil {
		if err := a.restoreID(saved, "cli_id"); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if reg.Config == nil {
		reg.Config = &registry.Config{}
	}
	reg.Config.SeparateCLI = true
	reg.Config.CLIAccountID = account.ID
	if err := a.Store.Save(reg); err != nil {
		return err
	}
	if err := a.backupTransaction(before); err != nil {
		return err
	}
	if err := os.Remove(a.journalPath()); err != nil {
		return err
	}
	committed = true
	fmt.Fprintf(a.Out, "Configured separate CLI account: %s.\nLaunch the official CLI with AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1. Desktop switching now leaves CLI credentials unchanged.\n", account.DisplayName())
	return nil
}

// Preserve official CLI refresh results before explicitly changing its account.
func (a *App) saveLiveCLI(reg *registry.Registry) error {
	if err := private.CheckPath(a.Storage.FilePath); err != nil {
		return err
	}
	raw, err := os.ReadFile(a.Storage.FilePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	account, err := reg.Match(raw)
	if err != nil {
		return err
	}
	if account == nil {
		return nil
	}
	if state, err := a.loadState(a.bundlePath(account.ID)); err == nil {
		data, err := os.ReadFile(a.Storage.InstallationPath())
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		state.Files["cli_id"] = data
		if err := a.saveState(a.bundlePath(account.ID), state); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return a.Store.SaveToken(account.ID, raw)
}
