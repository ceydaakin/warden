package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/ceydaakin/warden/internal/detect"
	"github.com/ceydaakin/warden/internal/finding"
	"github.com/ceydaakin/warden/internal/store"
)

// cleanCmd cleans by id, for scripts and the menu bar app. It always runs a
// fresh scan first, so an id from an old report is re-checked, never trusted.
func (a *App) cleanCmd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("clean", flag.ContinueOnError)
	ids := fs.String("id", "", "comma-separated finding ids from `warden scan --json`")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	dry := fs.Bool("dry-run", false, "show what would happen, change nothing")
	all := fs.Bool("all", false, "clean every finding that can be cleaned")
	if err := fs.Parse(args); err != nil {
		return err
	}
	want := splitIDs(*ids)
	if len(want) == 0 && !*all {
		return errors.New("clean needs --id or --all")
	}
	chosen := choose(a.Out, a.deepScan(ctx), want, *all)
	if len(chosen) == 0 {
		return nil
	}
	if !*yes && !*dry {
		if !a.IsTTY {
			return errors.New("not a terminal: pass --yes to confirm")
		}
		for _, f := range chosen {
			fmt.Fprintf(a.Out, "  %s  %s\n", finding.HumanBytes(f.Bytes), f.Title)
		}
		fmt.Fprint(a.Out, "Clean these? [y/N] ")
		ans, _ := a.In.ReadString('\n')
		if ans != "y\n" && ans != "yes\n" {
			fmt.Fprintln(a.Out, "Nothing cleaned.")
			return nil
		}
	}
	return a.clean(ctx, chosen, *dry)
}

// choose picks from a fresh scan: every cleanable finding with all, else the
// asked ids. An id the scan no longer has is reported and skipped.
func choose(w io.Writer, rep detect.Report, want []string, all bool) []finding.Finding {
	var chosen []finding.Finding
	if all {
		for _, f := range rep.Findings {
			if f.Status == finding.Cleanable {
				chosen = append(chosen, f)
			}
		}
		return chosen
	}
	byID := map[string]finding.Finding{}
	for _, f := range rep.Findings {
		byID[f.ID] = f
	}
	for _, id := range want {
		f, ok := byID[id]
		if !ok {
			fmt.Fprintf(w, "%s: no longer found, skipped\n", id)
			continue
		}
		chosen = append(chosen, f)
	}
	return chosen
}

// clean applies findings with a fresh open-file list and logs every result.
func (a *App) clean(ctx context.Context, chosen []finding.Finding, dry bool) error {
	of, ofErr := detect.ReadOpenFiles(ctx, a.H)
	actor := a.actor(dry)
	var freed, trashed int64
	failed := 0
	for _, f := range chosen {
		r := actor.Apply(ctx, f, of, ofErr)
		if err := store.AppendOp(a.Paths.OpLog, r); err != nil {
			fmt.Fprintln(a.Err, "warden: could not write the log:", err)
		}
		switch {
		case !r.OK:
			failed++
			fmt.Fprintf(a.Out, "  ✗ %s: %s\n", f.Title, r.Error)
		default:
			verb := "done"
			if dry {
				verb = "would clean"
			}
			fmt.Fprintf(a.Out, "  ✓ %s (%s)\n", f.Title, verb)
			if r.Backup != "" {
				fmt.Fprintf(a.Out, "      uncommitted work saved to %s\n", r.Backup)
			}
			if f.Action == finding.Trash {
				trashed += f.Bytes
			} else if f.Kind != finding.Process {
				freed += f.Bytes
			}
		}
	}
	if !dry {
		fmt.Fprintf(a.Out, "\nFreed %s.", finding.HumanBytes(freed))
		if trashed > 0 {
			fmt.Fprintf(a.Out, " %s more is in the Trash: empty it to free that space.", finding.HumanBytes(trashed))
		}
		fmt.Fprintln(a.Out)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d items were not cleaned", failed, len(chosen))
	}
	return nil
}
