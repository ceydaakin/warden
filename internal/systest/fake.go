// Package systest provides a fake Host for tests: scripted command output,
// a fixed clock, and a record of every command run.
package systest

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ceydaakin/warden/internal/sys"
)

// Runner answers commands from a table keyed by "name arg1 arg2 ...".
// Unknown commands fail, so a test notices calls it did not expect.
type Runner struct {
	mu      sync.Mutex
	Outputs map[string]string
	Errors  map[string]error
	Calls   []string
	// Fallback runs commands not in the table (e.g. real git in a temp repo).
	Fallback sys.Runner
}

var ErrUnexpected = errors.New("unexpected command")

func (r *Runner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	key := strings.Join(append([]string{name}, args...), " ")
	r.mu.Lock()
	r.Calls = append(r.Calls, key)
	out, ok := r.Outputs[key]
	err := r.Errors[key]
	r.mu.Unlock()
	if ok || err != nil {
		return []byte(out), err
	}
	if r.Fallback != nil {
		return r.Fallback.Run(ctx, name, args...)
	}
	return nil, ErrUnexpected
}

func (r *Runner) Called(prefix string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, c := range r.Calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

// Host returns a Host rooted at home with a fixed clock and the given runner.
func Host(home string, r *Runner, now time.Time) *sys.Host {
	return &sys.Host{
		Run:        r,
		Home:       home,
		User:       "testuser",
		UID:        501,
		Now:        func() time.Time { return now },
		DirSize:    sys.DirSize,
		Disk:       func() (uint64, uint64, error) { return 50 << 30, 500 << 30, nil },
		Has:        func(string) bool { return false },
		TmpRoot:    filepath.Join(home, "claude-tmp"),
		VarTmpDir:  filepath.Join(home, "var-tmp"),
		UserTmpDir: filepath.Join(home, "user-tmp"),
		RustupHome: filepath.Join(home, ".rustup"),
	}
}
