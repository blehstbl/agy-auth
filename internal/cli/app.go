package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fikrilal/agy-auth/internal/agy"
	"github.com/fikrilal/agy-auth/internal/desktop"
	"github.com/fikrilal/agy-auth/internal/private"
	"github.com/fikrilal/agy-auth/internal/registry"
)

var Version = "0.6.3"

type App struct {
	SeparateCLI bool
	CheckCLI    func() error
	Timings     bool
	In          io.Reader
	Out, Err    io.Writer
	Store       *registry.Store
	Storage     *agy.Storage
	Desktop     *desktop.Manager
}

func New() (*App, error) {
	store, err := registry.DefaultStore()
	if err != nil {
		return nil, err
	}
	storage := agy.DefaultStorage()
	storage.Backup = store.Backups
	var desk *desktop.Manager
	if os.Getenv("AGY_AUTH_AGY_TOKEN_FILE") == "" || os.Getenv("AGY_DESKTOP_HOME") != "" {
		desk = desktop.NewManager("", "", "")
	}
	return &App{In: os.Stdin, Out: os.Stdout, Err: os.Stderr, Store: store, Storage: storage, Desktop: desk}, nil
}

func (a *App) Run(args []string) int {
	if err := a.run(args); err != nil {
		fmt.Fprintf(a.Err, "agy-auth: %v\n", err)
		return 1
	}
	return 0
}

func (a *App) run(args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		fmt.Fprintln(a.Out, helpText)
		return nil
	}
	cmd := args[0]
	args = args[1:]
	if cmd == "version" {
		if len(args) > 0 {
			return errors.New("version takes no options")
		}
		fmt.Fprintln(a.Out, Version)
		return nil
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(a.Err)
	alias := fs.String("alias", "", "account label for add")
	target := fs.String("target", "all", "desktop, cli, or all")
	withCLI := fs.Bool("with-cli", false, "switch the CLI account as well as Desktop")
	asJSON := fs.Bool("json", false, "JSON output")
	timings := fs.Bool("timings", false, "print local switch stage durations")
	relaunch := fs.Bool("relaunch", false, "launch Desktop after switching")
	// Accept options after selectors, as users naturally type switch personal --target desktop.
	var flags, selectors []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "--") {
			flags = append(flags, arg)
			if (arg == "--alias" || arg == "--target") && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			selectors = append(selectors, arg)
		}
	}
	if err := fs.Parse(append(flags, selectors...)); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	a.Timings = *timings
	if *target != "all" && *target != "desktop" && *target != "cli" {
		return errors.New("target must be all, desktop, or cli")
	}
	if err := private.Dir(a.Store.Dir); err != nil {
		return err
	}
	unlock, err := private.Lock(filepath.Join(a.Store.Dir, "operation.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	if cmd == "recover" {
		return a.recover()
	}
	if _, err := os.Stat(a.journalPath()); err == nil {
		return errors.New("unfinished switch: close all agy CLI sessions and run agy-auth recover")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	reg, err := a.Store.Load()
	if err != nil {
		return err
	}
	a.SeparateCLI = reg.Config != nil && reg.Config.SeparateCLI
	explicitTarget := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "target" {
			explicitTarget = true
		}
	})
	if *withCLI {
		if cmd != "switch" && cmd != "use" {
			return errors.New("--with-cli is a switch option")
		}
		if explicitTarget && *target != "all" {
			return errors.New("--with-cli cannot be combined with a different --target")
		}
		*target = "all"
	} else if a.SeparateCLI && !explicitTarget && (cmd == "switch" || cmd == "use" || cmd == "add") {
		*target = "desktop"
	}
	if a.SeparateCLI && cmd == "add" && *target != "desktop" {
		return errors.New("add captures Desktop in separate mode; use cli-account to select a saved CLI account")
	}
	switch cmd {
	case "cli-account":
		if fs.NArg() != 1 {
			return errors.New("cli-account requires one saved account selector")
		}
		acc, err := resolve(reg, fs.Arg(0))
		if err != nil {
			return err
		}
		return a.configureSeparateCLI(reg, acc)
	case "list", "ls":
		if fs.NArg() != 0 {
			return errors.New("list takes no selectors")
		}
		if *asJSON {
			data, err := json.MarshalIndent(reg, "", "  ")
			if err != nil {
				return err
			}
			fmt.Fprintln(a.Out, string(data))
			return nil
		}
		for i, acc := range reg.Accounts {
			mark := " "
			if reg.Active == acc.ID {
				mark = "*"
			}
			fmt.Fprintf(a.Out, "%s %d  %s\n", mark, i+1, acc.DisplayName())
		}
		return nil
	case "status", "path":
		fmt.Fprintf(a.Out, "Store: %s\nCLI token: %s\nDesktop token: %s\nOffline: yes\nShared OS credential: %s / %s\n", a.Store.Dir, a.Storage.FilePath, a.Storage.DesktopFilePath, a.Storage.Service, a.Storage.User)
		if a.Desktop != nil {
			fmt.Fprintf(a.Out, "Desktop profile: %s\n", a.Desktop.ConfigDir)
		}
		if a.SeparateCLI {
			if acc := reg.FindByID(reg.Config.CLIAccountID); acc != nil {
				fmt.Fprintf(a.Out, "Separate CLI file account: %s\nDesktop switching leaves CLI credentials unchanged.\n", acc.DisplayName())
			}
		}
		return nil
	case "add":
		if fs.NArg() != 0 {
			return errors.New("add takes --alias, not a selector")
		}
		return a.add(*alias, *target)
	case "switch", "use":
		if fs.NArg() == 0 {
			for i, acc := range reg.Accounts {
				fmt.Fprintf(a.Out, "%d  %s\n", i+1, acc.DisplayName())
			}
			fmt.Fprint(a.Out, "Switch to: ")
			line, err := bufio.NewReader(a.In).ReadString('\n')
			if err != nil {
				return err
			}
			selectors = []string{strings.TrimSpace(line)}
		} else {
			selectors = fs.Args()
		}
		if len(selectors) != 1 {
			return errors.New("switch requires one account selector")
		}
		query := selectors[0]
		if query == "-" {
			query = reg.Previous
			if query == "" {
				return errors.New("no previous account")
			}
		}
		acc, err := resolve(reg, query)
		if err != nil {
			return err
		}
		if a.SeparateCLI && *target == "cli" {
			return a.configureSeparateCLI(reg, acc)
		}
		if *target == "all" {
			a.SeparateCLI = false
		}
		return a.switchTo(reg, acc, *target, *relaunch)
	case "remove", "rm":
		if fs.NArg() != 1 {
			return errors.New("remove requires one account selector")
		}
		acc, err := resolve(reg, fs.Arg(0))
		if err != nil {
			return err
		}
		reg.Remove(acc.ID)
		if err := a.Store.Save(reg); err != nil {
			return err
		}
		if err := a.Store.DeleteToken(acc.ID); err != nil {
			return err
		}
		if err := os.Remove(a.bundlePath(acc.ID)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		fmt.Fprintln(a.Out, "Removed saved account; official application session remains signed in.")
		return nil
	default:
		return fmt.Errorf("unknown command %q; run agy-auth help", cmd)
	}
}

func resolve(reg *registry.Registry, query string) (*registry.Account, error) {
	matches := reg.Resolve(query)
	if len(matches) != 1 {
		return nil, errors.New("account selector must match exactly one saved account")
	}
	acc := matches[0]
	return &acc, nil
}

const helpText = `agy-auth: offline Antigravity account switcher

  add --alias personal [--target all|desktop|cli]
  list [--json]
  switch personal [--with-cli | --target cli] [--relaunch] [--timings]
  switch -
  cli-account pro
  remove personal
  status
  recover
  version

Authenticate using official Antigravity only. Close all agy CLI sessions before
adding, switching, or recovering, except separate Desktop switches.
Switching leaves Desktop closed by default.
Use --relaunch to open Desktop after switching, or launch it yourself.
Once CLI isolation is configured, switch changes Desktop only by default.
Use --with-cli to change both accounts, or --target cli to change only CLI.
The official CLI must launch with AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1.
Saved sessions and backups are encrypted; Google may still require sign-in if a
session is revoked. No quota, OAuth, refresh, telemetry, or update requests.`

// stopDesktop refuses to continue if process enumeration or shutdown fails.
func (a *App) stopDesktop() (bool, error) {
	if a.Desktop == nil {
		return false, nil
	}
	running, pid, err := a.Desktop.IsRunning()
	if err != nil {
		return false, err
	}
	if !running {
		return false, nil
	}
	if err := a.Desktop.Terminate(pid, 5*time.Second); err != nil {
		return false, err
	}
	running, _, err = a.Desktop.IsRunning()
	if err != nil {
		return false, err
	}
	if running {
		return false, desktop.ErrRunningProcess
	}
	return true, nil
}
func (a *App) restart(wasRunning bool) error {
	if wasRunning && a.Desktop != nil {
		return a.Desktop.Relaunch()
	}
	return nil
}
