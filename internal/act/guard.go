// Package act changes the machine. Every action re-checks its target right
// before acting, and refuses (fails closed) when it cannot prove it is safe.
package act

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ceydaakin/warden/internal/detect"
	"github.com/ceydaakin/warden/internal/finding"
	"github.com/ceydaakin/warden/internal/sys"
)

var ErrRefused = errors.New("refused")

func refuse(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrRefused, fmt.Sprintf(format, a...))
}

// resolve cleans a path and follows symlinks, so a link cannot point a delete
// outside the allowed places.
func resolve(p string) (string, error) {
	if !filepath.IsAbs(p) {
		return "", refuse("path is not absolute: %s", p)
	}
	r, err := filepath.EvalSymlinks(filepath.Clean(p))
	if err != nil {
		return "", refuse("cannot resolve %s: %v", p, err)
	}
	return r, nil
}

// allowedPath is the allowlist per action. Anything not matched is refused.
func allowedPath(ctx context.Context, h *sys.Host, roots []string, a finding.Action, p string, of *detect.OpenFiles, ofErr error) error {
	if st, err := os.Lstat(p); err != nil {
		return refuse("%s does not exist", p)
	} else if st.Mode()&os.ModeSymlink != 0 {
		return refuse("%s is a symlink; warden only cleans real folders", p)
	}
	rp, err := resolve(p)
	if err != nil {
		return err
	}
	switch a {
	case finding.Delete:
		if st, err := os.Lstat(p); err != nil || !st.IsDir() {
			return refuse("%s is not a directory", p)
		}
		for _, c := range detect.CacheDirs {
			if cp, err := filepath.EvalSymlinks(filepath.Join(h.Home, c.Rel)); err == nil && cp == rp {
				return nil
			}
		}
		for _, c := range detect.TempCaches {
			if realDirMatches(c.Path(h), rp) {
				return nil
			}
		}
		if detect.IsGoBuildTempDir(h, rp) {
			return stillIdle(h, rp, detect.GoBuildMinIdle)
		}
		if repoRoot, relPath, ok := detect.IsAllowedDepDir(roots, rp); ok {
			if st, why := detect.CheckDepDir(ctx, h, roots, repoRoot, relPath, of, ofErr); st != finding.Cleanable {
				return refuse("%s: %s", p, why)
			}
			return nil
		}
		return refuse("%s is not a known cache folder", p)
	case finding.Trash:
		base, err := filepath.EvalSymlinks(h.ClaudeTmp())
		if err == nil && strictlyUnder(rp, base) {
			return stillIdle(h, rp, detect.ScratchMinIdle)
		}
		return refuse("%s is not inside the Claude temp folder", p)
	case finding.WorktreeRemove:
		if !detect.IsLinkedWorktree(p) {
			return refuse("%s is not a linked git worktree", p)
		}
		main := detect.WorktreeMainRepo(ctx, h, p)
		if main == "" {
			return refuse("cannot find the main repository of %s", p)
		}
		mr, err := resolve(main)
		if err != nil {
			return err
		}
		for _, r := range roots {
			rr, err := filepath.EvalSymlinks(r)
			if err != nil {
				continue
			}
			if mr == rr || strictlyUnder(mr, rr) {
				return nil
			}
		}
		return refuse("%s is not a worktree of a repo inside a project root", p)
	}
	return refuse("action %s does not take a path", a)
}

// stillIdle refuses a folder written to since the scan, e.g. while the user was
// reading the prompt.
func stillIdle(h *sys.Host, p string, min time.Duration) error {
	if detect.IdleFor(h, p) < min {
		return refuse("%s was used again after the scan", p)
	}
	return nil
}

// realDirMatches reports whether allowed is a real folder (not a symlink)
// that resolves to rp. A symlinked allowlist entry never lets its target in.
func realDirMatches(allowed, rp string) bool {
	if allowed == "" {
		return false
	}
	st, err := os.Lstat(allowed)
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return false
	}
	ap, err := filepath.EvalSymlinks(allowed)
	return err == nil && ap == rp
}

func strictlyUnder(p, base string) bool {
	return p != base && strings.HasPrefix(p, base+string(filepath.Separator))
}

// notHeld refuses when any process holds the path, or when that is unknown.
func notHeld(of *detect.OpenFiles, ofErr error, p string) error {
	if ofErr != nil || of == nil {
		return refuse("could not check whether %s is in use", p)
	}
	if held, pid := of.Holds(p); held {
		return refuse("%s is in use by pid %d", p, pid)
	}
	return nil
}
