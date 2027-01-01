package detect

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/ceydaakin/warden/internal/sys"
)

// OpenFiles is every path (cwd or open file) held by the user's processes.
type OpenFiles struct {
	paths []string // sorted
	pids  map[string]int
}

// ErrNoOpenFiles means lsof gave nothing usable. Callers must then treat every
// path as possibly in use (fail closed), never as free.
var ErrNoOpenFiles = errors.New("could not list open files")

// maxOpenPaths caps how many open-file paths we keep. lsof for a busy user
// lists tens of thousands of system libraries that warden never offers.
var maxOpenPaths = 50_000

// ReadOpenFiles runs lsof once for the current user. lsof exits non-zero when
// some files are unreadable, so that output is still used. A list cut short
// because lsof was killed (timeout) is not: the missing paths would look free.
func ReadOpenFiles(ctx context.Context, h *sys.Host) (*OpenFiles, error) {
	out, err := h.Run.Run(ctx, "lsof", "-n", "-P", "-w", "-u", strconv.Itoa(h.UID), "-Fn")
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || !exit.Exited()) {
		return nil, ErrNoOpenFiles
	}
	of := parseLsof(out)
	if len(of.paths) == 0 {
		return nil, ErrNoOpenFiles
	}
	return of, nil
}

func parseLsof(out []byte) *OpenFiles {
	of := &OpenFiles{pids: map[string]int{}}
	pid := 0
	for _, line := range strings.Split(string(out), "\n") {
		if len(line) < 2 {
			continue
		}
		switch line[0] {
		case 'p':
			pid, _ = strconv.Atoi(line[1:])
		case 'n':
			p := line[1:]
			if !strings.HasPrefix(p, "/") {
				continue
			}
			p = filepath.Clean(strings.TrimSuffix(p, " (deleted)"))
			if !keepOpenPath(p) {
				continue
			}
			p = strings.ToLower(p) // Holds compares without case
			if _, seen := of.pids[p]; !seen {
				if len(of.paths) >= maxOpenPaths {
					continue
				}
				of.pids[p] = pid
				of.paths = append(of.paths, p)
			}
		}
	}
	sort.Strings(of.paths)
	return of
}

// Holds reports whether any process holds path or something under it, and
// which pid. /tmp and /private/tmp are the same place on macOS, and so are
// ~/Projects and ~/projects: case is ignored, which can only keep more.
func (o *OpenFiles) Holds(path string) (bool, int) {
	for _, p := range aliases(strings.ToLower(filepath.Clean(path))) {
		if pid, ok := o.pids[p]; ok {
			return true, pid
		}
		// Search for p+"/" itself: "/a/b-c" sorts between "/a/b" and "/a/b/x".
		i := sort.SearchStrings(o.paths, p+"/")
		if i < len(o.paths) && strings.HasPrefix(o.paths[i], p+"/") {
			return true, o.pids[o.paths[i]]
		}
	}
	return false, 0
}

// keepOpenPath drops OS and app-bundle files. Caches and worktrees live under
// the home folder or /tmp; keeping /usr and /Applications only inflates RAM.
func keepOpenPath(p string) bool {
	// Keep mounted Simulator runtimes so open-file checks work on real macOS.
	for _, allow := range []string{
		"/private/var/run/com.apple.security.cryptexd/mnt/",
		"/Library/Developer/CoreSimulator/Volumes/",
	} {
		if p == strings.TrimSuffix(allow, "/") || strings.HasPrefix(p, allow) {
			return true
		}
	}
	// Drop OS libraries and app bundles. Keep /opt and /usr/local: a leftover
	// worktree or $WARDEN_ROOTS can live there, and Holds must still see it.
	for _, pre := range []string{
		"/System/", "/bin/", "/sbin/", "/dev/",
		"/Library/", "/Applications/",
		"/usr/lib/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/share/",
		"/private/var/db/", "/private/var/run/", "/private/var/log/",
		"/opt/homebrew/",
	} {
		if p == strings.TrimSuffix(pre, "/") || strings.HasPrefix(p, pre) {
			return false
		}
	}
	return true
}

func aliases(p string) []string {
	if rest, ok := strings.CutPrefix(p, "/private/tmp"); ok {
		return []string{p, "/tmp" + rest}
	}
	if rest, ok := strings.CutPrefix(p, "/tmp"); ok {
		return []string{p, "/private/tmp" + rest}
	}
	if rest, ok := strings.CutPrefix(p, "/private/var"); ok {
		return []string{p, "/var" + rest}
	}
	if rest, ok := strings.CutPrefix(p, "/var"); ok {
		return []string{p, "/private/var" + rest}
	}
	return []string{p}
}
