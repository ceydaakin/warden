package cli

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/ceydaakin/warden/internal/detect"
	"github.com/ceydaakin/warden/internal/finding"
	"github.com/ceydaakin/warden/internal/launchd"
	"github.com/ceydaakin/warden/internal/notify"
	"github.com/ceydaakin/warden/internal/store"
)

// Watch budget: the deep scan walks folders, so it runs at most once a day,
// or hourly while the disk is below 15% free. Every other run is a fast check.
const (
	deepEvery        = 24 * time.Hour
	deepEveryLowDisk = time.Hour
	lowDiskRatio     = 0.15
)

func (a *App) watchCmd(ctx context.Context, args []string) error {
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}
	switch sub {
	case "":
		return a.watchOnce(ctx)
	case "install":
		bin, err := os.Executable()
		if err != nil {
			return err
		}
		if err := launchd.Install(ctx, a.H, bin, a.Paths.WatchLog); err != nil {
			return err
		}
		fmt.Fprintf(a.Out, "Background watcher on: a light check every %d min, notifications only.\n", launchd.IntervalSeconds/60)
		return nil
	case "uninstall":
		if err := launchd.Uninstall(ctx, a.H); err != nil {
			return err
		}
		fmt.Fprintln(a.Out, "Background watcher off.")
		return nil
	case "status":
		if launchd.Loaded(ctx, a.H) {
			fmt.Fprintln(a.Out, "Background watcher: on")
		} else {
			fmt.Fprintln(a.Out, "Background watcher: off (turn on with `warden watch install`)")
		}
		st, _ := store.LoadState(a.Paths.State)
		if !st.Report.Time.IsZero() {
			fmt.Fprintf(a.Out, "Last check: %s, last full scan: %s\n", st.Report.Time.Local().Format("Jan 2 15:04"), st.LastDeep.Local().Format("Jan 2 15:04"))
		}
		return nil
	}
	return fmt.Errorf("unknown watch command %q", sub)
}

// watchOnce never changes anything on the machine except warden's own state
// file; it only notifies.
func (a *App) watchOnce(ctx context.Context) error {
	st, err := store.LoadState(a.Paths.State)
	if err != nil {
		return err
	}
	now := a.H.Now()
	mode := detect.Fast
	if needDeep(a, st.LastDeep, now) {
		mode = detect.Deep
	}
	rep := detect.Scan(ctx, a.H, mode, a.Roots)
	if mode == detect.Deep {
		st.LastDeep = now
	} else {
		rep.Findings = append(rep.Findings, folderFindings(st.Report.Findings)...)
		detect.Sort(rep.Findings)
	}
	st.Seen = store.Remember(st.Seen, rep)
	st.Report = rep

	key, body := summary(rep, st.Seen)
	if key != st.Notified {
		if body != "" {
			if err := notify.Send(ctx, a.H.Run, "warden", body); err != nil {
				fmt.Fprintln(a.Err, "warden: notification failed:", err)
			}
		}
		st.Notified = key
	}
	return store.SaveState(a.Paths.State, st)
}

func needDeep(a *App, last, now time.Time) bool {
	if now.Sub(last) >= deepEvery {
		return true
	}
	free, total, err := a.H.Disk()
	low := err == nil && total > 0 && float64(free)/float64(total) < lowDiskRatio
	return low && now.Sub(last) >= deepEveryLowDisk
}

// folderFindings carries the last deep scan's folder results into a fast run.
func folderFindings(fs []finding.Finding) []finding.Finding {
	var out []finding.Finding
	for _, f := range fs {
		switch f.Kind {
		case finding.Scratch, finding.Worktree, finding.Cache:
			out = append(out, f)
		}
	}
	return out
}

// summary returns a key for the current set of problems and the notification
// text. Same key as last time means no new notification.
func summary(rep detect.Report, seen map[string]store.Seen) (key, body string) {
	var ids, parts []string
	var bytes int64
	n := 0
	for _, f := range rep.Findings {
		if f.Status != finding.Cleanable {
			continue
		}
		n++
		bytes += f.Bytes
		ids = append(ids, f.ID)
		if f.Kind == finding.Process || f.Kind == finding.Container {
			if c := seen[f.Signature].Count; c >= 3 {
				parts = append(parts, fmt.Sprintf("%s left running again (%d times)", strings.SplitN(f.Title, " (", 2)[0], c))
			}
		}
	}
	ids = append(ids, rep.Health.Alerts...) // codes, not text: text has live numbers
	sort.Strings(ids)
	sum := sha1.Sum([]byte(strings.Join(ids, ",")))
	key = hex.EncodeToString(sum[:8])

	if n > 0 {
		parts = append([]string{fmt.Sprintf("%d items can be cleaned (%s). Run `warden` to review.", n, finding.HumanBytes(bytes))}, parts...)
	}
	parts = append(parts, rep.Health.Warnings...)
	return key, strings.Join(parts, " · ")
}
