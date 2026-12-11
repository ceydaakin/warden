package cli

import (
	"bufio"
	"bytes"
	"context"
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

// --all takes every cleanable finding and nothing in use or kept.
func TestChooseAll(t *testing.T) {
	rep := detect.Report{Findings: []finding.Finding{
		{ID: "a", Status: finding.Cleanable},
		{ID: "b", Status: finding.InUse},
		{ID: "c", Status: finding.Keep},
		{ID: "d", Status: finding.Cleanable},
	}}
	var out bytes.Buffer
	got := choose(&out, rep, nil, true)
	if len(got) != 2 || got[0].ID != "a" || got[1].ID != "d" {
		t.Fatalf("choose all = %+v", got)
	}
	got = choose(&out, rep, []string{"b", "x"}, false)
	if len(got) != 1 || got[0].ID != "b" {
		t.Fatalf("choose by id = %+v", got)
	}
}
