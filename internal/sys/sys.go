// Package sys holds the seams between warden and the machine: running
// commands, the clock, the home directory and directory sizes. Detectors and
// actions take a *Host so tests can swap every seam for a fake.
package sys

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// Runner runs an external command and returns its stdout.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// Exec runs real commands. Timeout bounds each one, unless ctx already has a
// deadline: a Docker prune may need minutes, a probe must not.
type Exec struct{ Timeout time.Duration }

func (e Exec) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	t := e.Timeout
	if t == 0 {
		t = 20 * time.Second
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, name, args...)
	// The menu bar app has no locale, and lsof then escapes non-ASCII names, so
	// an open folder would not match its own path.
	cmd.Env = append(os.Environ(), "LC_ALL=en_US.UTF-8")
	return cmd.Output()
}

// Host bundles the seams one scan or action needs.
type Host struct {
	Run     Runner
	Home    string
	User    string
	UID     int
	Now     func() time.Time
	DirSize func(path string) int64
	// FreeBytes and TotalBytes of the volume that holds Home.
	Disk func() (free, total uint64, err error)
	// Exists reports whether an executable is on PATH (docker, gh, git).
	Has func(name string) bool
	// TmpRoot overrides ClaudeTmp (tests only).
	TmpRoot string
	// VarTmpDir, UserTmpDir, RustupHome override standard locations (tests).
	VarTmpDir  string
	UserTmpDir string
	RustupHome string
}

// Real returns a Host wired to this machine.
func Real() (*Host, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	username := ""
	if u, err := user.Current(); err == nil {
		username = u.Username
	}
	rustupHome := os.Getenv("RUSTUP_HOME")
	if rustupHome == "" {
		rustupHome = filepath.Join(home, ".rustup")
	}
	return &Host{
		Run:        Exec{},
		Home:       home,
		User:       username,
		UID:        os.Getuid(),
		Now:        time.Now,
		DirSize:    DirSize,
		Disk:       func() (uint64, uint64, error) { return diskUsage(home) },
		Has:        func(name string) bool { _, err := exec.LookPath(name); return err == nil },
		VarTmpDir:  "/private/var/tmp",
		UserTmpDir: os.TempDir(),
		RustupHome: rustupHome,
	}, nil
}

// ClaudeTmp is where Claude Code keeps per-session scratch and task output.
func (h *Host) ClaudeTmp() string {
	if h.TmpRoot != "" {
		return h.TmpRoot
	}
	return filepath.Join("/private/tmp", "claude-"+strconv.Itoa(h.UID))
}

// VarTmp returns /private/var/tmp (or the test override).
func (h *Host) VarTmp() string {
	if h.VarTmpDir != "" {
		return h.VarTmpDir
	}
	return "/private/var/tmp"
}

// UserTmp returns the per-user temp folder ($TMPDIR on macOS) or the test override.
func (h *Host) UserTmp() string {
	if h.UserTmpDir != "" {
		return h.UserTmpDir
	}
	return os.TempDir()
}

// RustupDir returns RUSTUP_HOME (default ~/.rustup) or the test override.
func (h *Host) RustupDir() string {
	if h.RustupHome != "" {
		return h.RustupHome
	}
	return filepath.Join(h.Home, ".rustup")
}

// maxLinkedFiles caps how many hard-linked files DirSize tracks (~80 B each),
// so a huge pnpm store or conda cache cannot blow up the scan's memory.
// Past the cap, further hard-linked files count as not freeable.
var maxLinkedFiles = 1 << 20

// maxWalkFiles caps how many regular files one DirSize walk stats, so a cache
// of millions of tiny files cannot pin CPU, RAM or Spotlight for minutes.
// Past the cap the size is a conservative lower bound.
var maxWalkFiles = 250_000

// walkMu allows only one folder walk at a time. Deep scan used to size
// scratch, worktrees and caches in parallel and the overlapping WalkDirs
// were what made the Mac hitch (CPU, RAM, mds_stores).
var walkMu sync.Mutex

// skipWalkDir names nested folders that are never freeable cache content and
// that Spotlight reindexes aggressively if we touch every file.
var skipWalkDir = map[string]bool{
	".git":                    true,
	".Trash":                  true,
	".Spotlight-V100":         true,
	".fseventsd":              true,
	".DocumentRevisions-V100": true,
}

// DirSize sums the size of the regular files that deleting path would free.
// A hard-linked file counts only when all its links are inside path: conda and
// pnpm can share most of their cache with environments that way (2026-12-11:
// conda showed 9.7 GB, only 1.6 GB was freeable). Blocks shared with an APFS
// clone do not count either, even when every clone is inside path (README,
// Open). Unreadable entries are skipped: a size is an estimate shown to the
// user, not a guard.
func DirSize(path string) int64 {
	walkMu.Lock()
	defer walkMu.Unlock()
	return dirSizeUnlocked(path)
}

func dirSizeUnlocked(path string) int64 {
	type inode struct{ dev, ino uint64 }
	var total int64
	var files int
	root := filepath.Clean(path)
	left := map[inode]uint64{} // links not yet seen inside path
	_ = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() && skipWalkDir[d.Name()] && filepath.Clean(p) != root {
			return fs.SkipDir
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if files >= maxWalkFiles {
			return fs.SkipAll
		}
		files++
		info, err := d.Info()
		if err != nil {
			return nil
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		size := info.Size()
		if ok {
			size = min(size, st.Blocks*512) // sparse files free only what is allocated
		}
		if private, ok := privateSize(p); ok {
			size = min(size, private) // blocks shared with an APFS clone stay
		}
		if !ok || st.Nlink <= 1 {
			total += size
			return nil
		}
		k := inode{uint64(st.Dev), st.Ino}
		n, seen := left[k]
		if !seen {
			if len(left) >= maxLinkedFiles {
				return nil
			}
			n = uint64(st.Nlink)
		}
		if n--; n == 0 {
			delete(left, k)
			total += size
		} else {
			left[k] = n
		}
		return nil
	})
	return total
}
