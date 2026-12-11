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
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// Runner runs an external command and returns its stdout.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// Exec runs real commands, each bounded by Timeout.
type Exec struct{ Timeout time.Duration }

func (e Exec) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	t := e.Timeout
	if t == 0 {
		t = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).Output()
}

// Host bundles the seams one scan or action needs.
type Host struct {
	Run     Runner
	Home    string
	UID     int
	Now     func() time.Time
	DirSize func(path string) int64
	// FreeBytes and TotalBytes of the volume that holds Home.
	Disk func() (free, total uint64, err error)
	// Exists reports whether an executable is on PATH (docker, gh, git).
	Has func(name string) bool
	// TmpRoot overrides ClaudeTmp (tests only).
	TmpRoot string
}

// Real returns a Host wired to this machine.
func Real() (*Host, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	return &Host{
		Run:     Exec{},
		Home:    home,
		UID:     os.Getuid(),
		Now:     time.Now,
		DirSize: DirSize,
		Disk:    func() (uint64, uint64, error) { return diskUsage(home) },
		Has: func(name string) bool {
			_, err := exec.LookPath(name)
			return err == nil
		},
	}, nil
}

// ClaudeTmp is where Claude Code keeps per-session scratch and task output.
func (h *Host) ClaudeTmp() string {
	if h.TmpRoot != "" {
		return h.TmpRoot
	}
	return filepath.Join("/private/tmp", "claude-"+strconv.Itoa(h.UID))
}

// maxLinkedFiles caps how many hard-linked files DirSize tracks (~80 B each),
// so a huge pnpm store or conda cache cannot blow up the scan's memory.
// Past the cap, further hard-linked files count as not freeable.
var maxLinkedFiles = 1 << 20

// DirSize sums the size of the regular files that deleting path would free.
// A hard-linked file counts only when all its links are inside path: conda and
// pnpm can share most of their cache with environments that way (2026-12-11:
// conda showed 9.7 GB, only 1.6 GB was freeable). APFS clones are not seen
// (README, Open). Unreadable entries are skipped: a size is an estimate shown
// to the user, not a guard.
func DirSize(path string) int64 {
	type inode struct{ dev, ino uint64 }
	var total int64
	left := map[inode]uint64{} // links not yet seen inside path
	_ = filepath.WalkDir(path, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Nlink <= 1 {
			total += info.Size()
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
			total += info.Size()
		} else {
			left[k] = n
		}
		return nil
	})
	return total
}
