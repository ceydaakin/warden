// Package store keeps warden's files: the last report (read by the menu bar
// app), the operations log, and worktree backups.
package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/ceydaakin/warden/internal/act"
	"github.com/ceydaakin/warden/internal/detect"
)

type Paths struct {
	State, OpLog, Backups, WatchLog string
}

func DefaultPaths(home string) Paths {
	app := filepath.Join(home, "Library", "Application Support", "warden")
	logs := filepath.Join(home, "Library", "Logs", "warden")
	return Paths{
		State:    filepath.Join(app, "state.json"),
		Backups:  filepath.Join(app, "backups"),
		OpLog:    filepath.Join(logs, "operations.jsonl"),
		WatchLog: filepath.Join(logs, "watch.log"),
	}
}

// Seen tracks how often a kind of problem came back (new pid, new container).
type Seen struct {
	Count int       `json:"count"`
	Last  time.Time `json:"last"`
	IDs   []string  `json:"ids"` // newest last, capped
}

const seenIDCap = 20

type State struct {
	Report   detect.Report   `json:"report"`
	LastDeep time.Time       `json:"last_deep"`
	Seen     map[string]Seen `json:"seen"`
	Notified string          `json:"notified"` // key of the last notified set
}

func LoadState(path string) (State, error) {
	st := State{Seen: map[string]Seen{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return State{Seen: map[string]Seen{}}, nil // a corrupt state only loses history
	}
	if st.Seen == nil {
		st.Seen = map[string]Seen{}
	}
	return st, nil
}

// SaveState writes atomically so the menu bar app never reads half a file.
func SaveState(path string, st State) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Remember records each finding's signature once per distinct id and returns
// the updated map; the input is not changed.
func Remember(seen map[string]Seen, rep detect.Report) map[string]Seen {
	out := make(map[string]Seen, len(seen))
	for k, v := range seen {
		out[k] = v
	}
	for _, f := range rep.Findings {
		s := out[f.Signature]
		if contains(s.IDs, f.ID) {
			continue
		}
		ids := append(append([]string{}, s.IDs...), f.ID)
		if len(ids) > seenIDCap {
			ids = ids[len(ids)-seenIDCap:]
		}
		out[f.Signature] = Seen{Count: s.Count + 1, Last: rep.Time, IDs: ids}
	}
	return out
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func AppendOp(path string, r act.Result) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	return err
}

func ReadOps(path string) ([]act.Result, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var ops []act.Result
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		var r act.Result
		if json.Unmarshal(sc.Bytes(), &r) == nil {
			ops = append(ops, r)
		}
	}
	return ops, sc.Err()
}
