package cli

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ceydaakin/warden/internal/detect"
	"github.com/ceydaakin/warden/internal/finding"
	"github.com/ceydaakin/warden/internal/store"
	"github.com/ceydaakin/warden/internal/systest"
)

func TestParsePick(t *testing.T) {
	cases := map[string][]int{"": nil, "1": {1}, "1,3-5": {1, 3, 4, 5}, " 2 , 2 ": {2}, "a": {1, 2, 3, 4, 5}}
	for in, want := range cases {
		got, err := ParsePick(in, 5)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("ParsePick(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"0", "6", "x", "3-1", "1-9"} {
		if _, err := ParsePick(bad, 5); err == nil {
			t.Errorf("ParsePick(%q) accepted", bad)
		}
	}
}

// The watcher notifies once per new set of problems and never acts.
func TestWatchNotifiesOnlyOnChange(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	r := &systest.Runner{Outputs: map[string]string{
		"ps -Ao pid=,ppid=,uid=,etime=,rss=,args=":        "28639 1 501 06:20:40 23808 node firebase emulators:start\n",
		"sysctl -n vm.loadavg":                            "{ 30.0 3.0 2.0 }",
		"sysctl -n hw.ncpu":                               "12",
		"sysctl -n vm.swapusage":                          "total = 1024.00M  used = 100.00M  free = 924.00M",
		"lsof -a -n -P -p 28639 -i TCP -s TCP:LISTEN -Fn": "",
		"lsof -n -P -w -u 501 -Fn":                        "p1\nn/x\n",
	}}
	home := t.TempDir()
	h := systest.Host(home, r, now)
	var out bytes.Buffer
	app := &App{H: h, Paths: store.DefaultPaths(home), Out: &out, Err: &out, In: bufio.NewReader(strings.NewReader(""))}
	osa := func() int { return r.Called("osascript") }
	// osascript is not in the table, so give it an answer.
	notifyKey := "osascript -e on run argv -e display notification (item 2 of argv) with title (item 1 of argv) -e end run warden"

	r.Outputs[notifyKey+" 1 items can be cleaned (24.4 MB). Run `warden` to review."] = ""
	if err := app.watchOnce(context.Background()); err != nil {
		t.Fatal(err, out.String())
	}
	if osa() != 1 {
		t.Fatalf("first run: %d notifications, want 1 (%v)", osa(), r.Calls)
	}
	// Same problems with a different load number: still no new notification.
	r.Outputs["sysctl -n vm.loadavg"] = "{ 40.0 3.0 2.0 }"
	if err := app.watchOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if osa() != 1 {
		t.Fatalf("same problems must not notify again, got %d", osa())
	}
	if r.Called("kill") != 0 || r.Called("docker stop") != 0 {
		t.Fatal("watcher acted")
	}
	st, _ := store.LoadState(filepath.Join(home, "Library", "Application Support", "warden", "state.json"))
	if len(st.Report.Findings) != 1 || st.Report.Findings[0].Status != finding.Cleanable {
		t.Fatalf("state not saved: %+v", st.Report)
	}
}

func TestSummaryRecurring(t *testing.T) {
	rep := detect.Report{Findings: []finding.Finding{{ID: "a", Kind: finding.Process, Title: "Firebase emulator (pid 9)", Status: finding.Cleanable, Signature: "process:Firebase emulator"}}}
	_, body := summary(rep, map[string]store.Seen{"process:Firebase emulator": {Count: 3}})
	if !strings.Contains(body, "Firebase emulator left running again (3 times)") {
		t.Fatalf("body %q", body)
	}
}

// cleanApp is an App whose deep scan finds one 200 MB npm cache that no
// process holds; every other probe fails, which the scan tolerates.
func cleanApp(t *testing.T, tty bool, in string) (*App, *bytes.Buffer, string) {
	t.Helper()
	home := t.TempDir()
	cache := filepath.Join(home, ".npm", "_cacache")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		t.Fatal(err)
	}
	r := &systest.Runner{Outputs: map[string]string{"lsof -n -P -w -u 501 -Fn": "p1\nn/x\n"}}
	h := systest.Host(home, r, time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	h.DirSize = func(string) int64 { return 200 << 20 }
	var out bytes.Buffer
	app := &App{H: h, Paths: store.DefaultPaths(home), Out: &out, Err: &out, In: bufio.NewReader(strings.NewReader(in)), IsTTY: tty}
	return app, &out, cache
}

// The flag guards of clean: both or neither is refused, and --all without a
// terminal needs --yes. Nothing is deleted in any of these.
func TestCleanRefuses(t *testing.T) {
	for _, args := range [][]string{{}, {"--id", "x", "--all", "--yes"}, {"--all"}} {
		app, _, cache := cleanApp(t, false, "")
		if err := app.cleanCmd(context.Background(), args); err == nil {
			t.Errorf("clean %v: want an error", args)
		}
		if _, err := os.Stat(cache); err != nil {
			t.Errorf("clean %v deleted the cache", args)
		}
	}
}

// --all takes every cleanable finding and nothing in use or kept; --id still
// picks one. Both checked as dry runs, then --all for real.
func TestCleanAllAndByID(t *testing.T) {
	rep := detect.Report{Findings: []finding.Finding{
		{ID: "a", Status: finding.Cleanable}, {ID: "b", Status: finding.InUse},
		{ID: "c", Status: finding.Keep}, {ID: "d", Status: finding.Cleanable},
	}}
	if got := cleanable(rep); len(got) != 2 || got[0].ID != "a" || got[1].ID != "d" {
		t.Fatalf("cleanable = %+v", got)
	}

	app, out, cache := cleanApp(t, false, "")
	id := finding.NewID(finding.Cache, cache)
	if err := app.cleanCmd(context.Background(), []string{"--id", id, "--dry-run"}); err != nil || !strings.Contains(out.String(), "npm cache (would clean)") {
		t.Fatalf("--id dry run: %v\n%s", err, out)
	}
	if err := app.cleanCmd(context.Background(), []string{"--all", "--yes"}); err != nil {
		t.Fatalf("--all: %v\n%s", err, out)
	}
	if _, err := os.Stat(cache); !os.IsNotExist(err) {
		t.Fatal("--all --yes left the cache")
	}
}

// The interactive prompt shows what "a = all" would free.
func TestScanPromptShowsTotal(t *testing.T) {
	app, out, _ := cleanApp(t, true, "\n")
	if err := app.scan(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if want := "a = all, " + finding.HumanBytes(200<<20); !strings.Contains(out.String(), want) {
		t.Fatalf("prompt lacks %q:\n%s", want, out)
	}
}

func TestActionLabelsExpanded(t *testing.T) {
	cases := map[finding.Action]string{
		finding.DockerImagePrune:   "prune unused Docker images",
		finding.DockerBuilderPrune: "prune Docker build cache",
		finding.SimRuntimeDelete:   "delete old simulator runtime",
		finding.RustupUninstall:    "uninstall old Rust toolchain",
	}
	for act, want := range cases {
		if got := actionLabel(act); got != want {
			t.Errorf("actionLabel(%q) = %q, want %q", act, got, want)
		}
	}
}
