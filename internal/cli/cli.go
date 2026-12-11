// Package cli is the thin command layer: parse flags, call detect/act/store,
// print. No rules live here.
package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/ceydaakin/warden/internal/act"
	"github.com/ceydaakin/warden/internal/detect"
	"github.com/ceydaakin/warden/internal/store"
	"github.com/ceydaakin/warden/internal/sys"
)

var Version = "dev"

type App struct {
	H      *sys.Host
	Paths  store.Paths
	Roots  []string
	In     *bufio.Reader
	Out    io.Writer
	Err    io.Writer
	IsTTY  bool
	Signal func(pid int, sig syscall.Signal) error
}

func New() (*App, error) {
	h, err := sys.Real()
	if err != nil {
		return nil, err
	}
	return &App{
		H:      h,
		Paths:  store.DefaultPaths(h.Home),
		Roots:  detect.Roots(h),
		In:     bufio.NewReader(os.Stdin),
		Out:    os.Stdout,
		Err:    os.Stderr,
		IsTTY:  isTerminal(os.Stdin.Fd()),
		Signal: syscall.Kill,
	}, nil
}

const usage = `warden: a Mac cleaner that knows what is running.

  warden                 scan, then pick what to clean
  warden scan [--json] [--fast]
  warden clean --id a1b2c3d4[,...] | --all [--yes] [--dry-run]
  warden history [--json]
  warden watch           one background check (run by launchd)
  warden watch install | uninstall | status
  warden version

Nothing is cleaned without your pick. Folders that a running process uses are
never offered. Log: ~/Library/Logs/warden/operations.jsonl
`

func (a *App) Run(ctx context.Context, args []string) int {
	cmd := "scan"
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "scan":
		err = a.scan(ctx, args)
	case "clean":
		err = a.cleanCmd(ctx, args)
	case "history":
		err = a.history(args)
	case "watch":
		err = a.watchCmd(ctx, args)
	case "version", "--version", "-v":
		fmt.Fprintln(a.Out, "warden", Version)
	case "help", "--help", "-h":
		fmt.Fprint(a.Out, usage)
	default:
		fmt.Fprintf(a.Err, "unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(a.Err, "warden:", err)
		return 1
	}
	return 0
}

func (a *App) actor(dry bool) *act.Actor {
	return &act.Actor{H: a.H, Roots: a.Roots, BackupDir: a.Paths.Backups, DryRun: dry, Signal: a.Signal}
}

// deepScan runs a full scan and stores it so the menu bar app sees it.
func (a *App) deepScan(ctx context.Context) detect.Report {
	rep := detect.Scan(ctx, a.H, detect.Deep, a.Roots)
	st, _ := store.LoadState(a.Paths.State)
	st.Report, st.LastDeep = rep, rep.Time
	st.Seen = store.Remember(st.Seen, rep)
	_ = store.SaveState(a.Paths.State, st)
	return rep
}

func (a *App) history(args []string) error {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ops, err := store.ReadOps(a.Paths.OpLog)
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(a.Out).Encode(ops)
	}
	if len(ops) == 0 {
		fmt.Fprintln(a.Out, "Nothing cleaned yet.")
		return nil
	}
	for _, r := range ops {
		state := "ok"
		if !r.OK {
			state = "failed: " + r.Error
		}
		if r.DryRun {
			state = "dry run, " + state
		}
		line := fmt.Sprintf("%s  %-15s %s  (%s)", r.Time.Local().Format("2006-01-02 15:04"), r.Action, r.Title, state)
		if r.Backup != "" {
			line += "\n                  backup: " + r.Backup
		}
		fmt.Fprintln(a.Out, line)
	}
	return nil
}

func splitIDs(s string) []string {
	var ids []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			ids = append(ids, p)
		}
	}
	return ids
}
