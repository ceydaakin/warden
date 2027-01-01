package detect

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ceydaakin/warden/internal/finding"
	"github.com/ceydaakin/warden/internal/sys"
)

// GoBuildMinIdle is how long a go-build* temp folder must be untouched.
const GoBuildMinIdle = 12 * time.Hour

var validUsernameRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// IsValidUsername reports whether u is safe to interpolate into "_bazel_<user>".
func IsValidUsername(u string) bool {
	if u == "" || u == "." || u == ".." || strings.Contains(u, "..") {
		return false
	}
	return validUsernameRe.MatchString(u)
}

// BazelCachePath returns <VarTmp>/_bazel_<User>, or "" if the username is invalid.
func BazelCachePath(h *sys.Host) string {
	if h == nil || !IsValidUsername(h.User) {
		return ""
	}
	return filepath.Join(h.VarTmp(), "_bazel_"+h.User)
}

// CursorSandboxCachePath returns <UserTmp>/cursor-sandbox-cache.
func CursorSandboxCachePath(h *sys.Host) string {
	if h == nil {
		return ""
	}
	return filepath.Join(h.UserTmp(), "cursor-sandbox-cache")
}

// ClangModuleCachePath returns clang's shared module cache in the per-user cache
// folder, which macOS keeps as "C" beside the temp folder "T". It is "" when
// $TMPDIR points anywhere else.
func ClangModuleCachePath(h *sys.Host) string {
	if h == nil {
		return ""
	}
	tmp := filepath.Clean(h.UserTmp())
	if filepath.Base(tmp) != "T" {
		return ""
	}
	return filepath.Join(filepath.Dir(tmp), "C", "clang", "ModuleCache")
}

// IsGoBuildTempDir reports whether resolvedPath is a direct "go-build*" child of UserTmp.
func IsGoBuildTempDir(h *sys.Host, resolvedPath string) bool {
	if h == nil || resolvedPath == "" {
		return false
	}
	base, err := filepath.EvalSymlinks(h.UserTmp())
	if err != nil {
		base = filepath.Clean(h.UserTmp())
	}
	rp := filepath.Clean(resolvedPath)
	return filepath.Dir(rp) == base && strings.HasPrefix(filepath.Base(rp), "go-build")
}

// IsBazelArgs reports whether a ps command line looks like a Bazel server or client.
func IsBazelArgs(args string) bool {
	if strings.Contains(args, "bazel(") {
		return true
	}
	fields := strings.Fields(args)
	if len(fields) == 0 {
		return false
	}
	base := filepath.Base(fields[0])
	return base == "bazel" || base == "bazel-real"
}

// IsCursorAppArgs reports whether a ps command line belongs to Cursor.app
// (not macOS's built-in CursorUIViewService).
func IsCursorAppArgs(args string) bool {
	return strings.Contains(args, "/Applications/Cursor.app/")
}

// IsCompilerArgs reports whether a ps command line is a C, Objective-C or Swift
// compiler, or the build tool that starts them.
func IsCompilerArgs(args string) bool {
	fields := strings.Fields(args)
	if len(fields) == 0 {
		return false
	}
	switch filepath.Base(fields[0]) {
	case "clang", "clang++", "swift", "swiftc", "swift-frontend", "swift-build", "xcodebuild":
		return true
	}
	return false
}

// ProcessRunning checks whether any process owned by uid matches matcher.
func ProcessRunning(procs []proc, uid int, matcher func(string) bool) (bool, int) {
	for _, p := range procs {
		if p.UID == uid && matcher(p.Args) {
			return true, p.PID
		}
	}
	return false, 0
}

// CheckProcessRunning runs ps once and checks whether any own-user process matches matcher.
func CheckProcessRunning(ctx context.Context, h *sys.Host, matcher func(string) bool) (bool, int, error) {
	out, err := h.Run.Run(ctx, "ps", psArgs...)
	if err != nil {
		return false, 0, err
	}
	running, pid := ProcessRunning(parsePS(out), h.UID, matcher)
	return running, pid, nil
}

// TempCache is a cache outside the home folder. Scan, allowlist and the check
// right before a delete all read TempCaches, so an entry cannot miss one.
type TempCache struct {
	Name, Reason string
	Path         func(*sys.Host) string
	InUseBy      func(args string) bool // matches the program that uses it
	App          string
}

var TempCaches = []TempCache{
	{"Bazel build cache", "rebuilt automatically on the next bazel build", BazelCachePath, IsBazelArgs, "Bazel"},
	{"Cursor sandbox cache", "rebuilt automatically by Cursor sandboxes", CursorSandboxCachePath, IsCursorAppArgs, "Cursor"},
	{"Clang module cache", "rebuilt automatically on the next build", ClangModuleCachePath, IsCompilerArgs, "a compiler"},
}

func tempCacheFindings(h *sys.Host, procs []proc, of *OpenFiles, ofErr error) []finding.Finding {
	var out []finding.Finding
	for _, c := range TempCaches {
		p := c.Path(h)
		if p == "" {
			continue
		}
		st, err := os.Lstat(p)
		if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			continue
		}
		size := h.DirSize(p)
		if size < cacheMinBytes {
			continue
		}
		f := finding.Finding{
			ID:        finding.NewID(finding.Cache, p),
			Kind:      finding.Cache,
			Title:     c.Name,
			Reason:    c.Reason,
			Target:    p,
			Bytes:     size,
			Status:    finding.Cleanable,
			Action:    finding.Delete,
			Signature: "cache:" + c.Name,
		}
		if held, pid := holds(of, ofErr, p); held {
			f.Status, f.Reason = finding.InUse, inUseReason(pid, ofErr)
		} else if running, pid := ProcessRunning(procs, h.UID, c.InUseBy); running {
			f.Status, f.Reason = finding.InUse, fmt.Sprintf("%s is running (pid %d)", c.App, pid)
		}
		out = append(out, f)
	}

	// Stale $TMPDIR/go-build* directories.
	entries, err := os.ReadDir(h.UserTmp())
	if err != nil {
		return out
	}
	now := h.Now()
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "go-build") {
			continue
		}
		p := filepath.Join(h.UserTmp(), e.Name())
		st, err := os.Lstat(p)
		if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			continue
		}
		size := h.DirSize(p)
		if size < cacheMinBytes {
			continue
		}
		idle := now.Sub(lastActivity(p))
		f := finding.Finding{
			ID:        finding.NewID(finding.Cache, p),
			Kind:      finding.Cache,
			Title:     "Go temp build dir (" + e.Name() + ")",
			Target:    p,
			Bytes:     size,
			Action:    finding.Delete,
			Signature: "cache:go-build temp",
		}
		switch held, pid := holds(of, ofErr, p); {
		case held:
			f.Status, f.Reason = finding.InUse, inUseReason(pid, ofErr)
		case idle < GoBuildMinIdle:
			f.Status, f.Reason = finding.Keep, "used "+humanAge(idle)+" ago"
		default:
			f.Status, f.Reason = finding.Cleanable, "idle "+humanAge(idle)+"; temp go build output"
		}
		out = append(out, f)
	}
	return out
}
