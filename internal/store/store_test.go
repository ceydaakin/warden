package store

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/ceydaakin/warden/internal/act"
	"github.com/ceydaakin/warden/internal/detect"
	"github.com/ceydaakin/warden/internal/finding"
)

func TestRememberCountsDistinctIDsWithoutMutating(t *testing.T) {
	in := map[string]Seen{}
	rep := detect.Report{Time: time.Now(), Findings: []finding.Finding{{ID: "a", Signature: "s"}}}
	one := Remember(in, rep)
	two := Remember(one, rep) // same id again: no change
	rep.Findings[0].ID = "b"
	three := Remember(two, rep)
	if len(in) != 0 || one["s"].Count != 1 || two["s"].Count != 1 || three["s"].Count != 2 {
		t.Fatalf("in=%v one=%v two=%v three=%v", in, one, two, three)
	}
}

func TestStateAndOpLogRoundTrip(t *testing.T) {
	dir := t.TempDir()
	p := DefaultPaths(dir)
	st := State{LastDeep: time.Unix(100, 0).UTC(), Seen: map[string]Seen{"x": {Count: 2}}, Notified: "k"}
	if err := SaveState(p.State, st); err != nil {
		t.Fatal(err)
	}
	got, err := LoadState(p.State)
	if err != nil || got.Notified != "k" || got.Seen["x"].Count != 2 || !got.LastDeep.Equal(st.LastDeep) {
		t.Fatalf("got %+v %v", got, err)
	}
	if err := AppendOp(p.OpLog, act.Result{ID: "1", OK: true}); err != nil {
		t.Fatal(err)
	}
	_ = AppendOp(p.OpLog, act.Result{ID: "2", Error: "refused"})
	ops, err := ReadOps(p.OpLog)
	if err != nil || len(ops) != 2 || ops[1].Error != "refused" {
		t.Fatalf("ops %+v %v", ops, err)
	}
	if empty, _ := LoadState(filepath.Join(dir, "missing.json")); empty.Seen == nil {
		t.Fatal("missing state must load empty, not nil map")
	}
}
