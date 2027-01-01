package detect

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ceydaakin/warden/internal/finding"
	"github.com/ceydaakin/warden/internal/sys"
)

// Rules for Claude Code temp folders under /private/tmp/claude-<uid>.
// On 2026-12-05 one session's scratchpad held 31 GB of Xcode build data.
const (
	ScratchMinIdle  = 12 * time.Hour
	scratchMinBytes = 50 << 20
)

type scratchDir struct {
	Path, Label string
}

// scratchDirs lists session scratchpads (s/<id>) and per-project task folders.
func scratchDirs(h *sys.Host) []scratchDir {
	root := h.ClaudeTmp()
	var dirs []scratchDir
	entries, _ := os.ReadDir(root)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		p := filepath.Join(root, e.Name())
		if e.Name() == "s" {
			sessions, _ := os.ReadDir(p)
			for _, s := range sessions {
				if s.IsDir() {
					dirs = append(dirs, scratchDir{filepath.Join(p, s.Name()), "Claude scratchpad, session " + s.Name()})
				}
			}
			continue
		}
		dirs = append(dirs, scratchDir{p, "Claude task output, " + projectLabel(h.Home, e.Name())})
	}
	return dirs
}

// projectLabel turns "-Users-me-GitHub-cv-tailor" into "GitHub-cv-tailor".
func projectLabel(home, name string) string {
	prefix := strings.ReplaceAll(home, "/", "-") + "-"
	if rest, ok := strings.CutPrefix(name, prefix); ok && rest != "" {
		return rest
	}
	if name == strings.ReplaceAll(home, "/", "-") {
		return "home"
	}
	return name
}

func scratchFindings(h *sys.Host, of *OpenFiles, ofErr error) []finding.Finding {
	var out []finding.Finding
	now := h.Now()
	for _, d := range scratchDirs(h) {
		size, biggest, biggestSize := sizeWithBiggest(h, d.Path)
		if size < scratchMinBytes {
			continue
		}
		f := finding.Finding{
			ID:        finding.NewID(finding.Scratch, d.Path),
			Kind:      finding.Scratch,
			Title:     d.Label,
			Target:    d.Path,
			Bytes:     size,
			Action:    finding.Trash,
			Signature: "scratch",
		}
		idle := now.Sub(lastActivity(d.Path))
		detail := ""
		if biggest != "" {
			detail = fmt.Sprintf(", mostly %s (%s)", biggest, finding.HumanBytes(biggestSize))
		}
		switch held, pid := holds(of, ofErr, d.Path); {
		case held:
			f.Status, f.Reason = finding.InUse, inUseReason(pid, ofErr)
		case idle < ScratchMinIdle:
			f.Status, f.Reason = finding.Keep, "used "+humanAge(idle)+" ago"+detail
		default:
			f.Status, f.Reason = finding.Cleanable, "idle "+humanAge(idle)+detail
		}
		out = append(out, f)
		if f.Status == finding.InUse {
			out = append(out, idleXcodeBuilds(h, d, of, ofErr)...)
		}
	}
	return out
}

// idleXcodeBuilds lists unused Xcode build folders in a session that something
// else keeps in use. On 2027-01-01 one forgotten emulator hid 12.8 GB of them.
func idleXcodeBuilds(h *sys.Host, d scratchDir, of *OpenFiles, ofErr error) []finding.Finding {
	var out []finding.Finding
	pad := filepath.Join(d.Path, "scratchpad")
	entries, _ := os.ReadDir(pad)
	for _, e := range entries {
		p := filepath.Join(pad, e.Name())
		if !e.IsDir() || !isDerivedData(p) {
			continue
		}
		if held, _ := holds(of, ofErr, p); held {
			continue
		}
		idle := h.Now().Sub(lastActivity(p))
		if idle < ScratchMinIdle {
			continue
		}
		size := h.DirSize(p)
		if size < scratchMinBytes {
			continue
		}
		out = append(out, finding.Finding{
			ID:        finding.NewID(finding.Scratch, p),
			Kind:      finding.Scratch,
			Title:     "Xcode build folder " + e.Name() + ", " + d.Label,
			Reason:    "idle " + humanAge(idle) + "; rebuilt on the next build",
			Target:    p,
			Bytes:     size,
			Status:    finding.Cleanable,
			Action:    finding.Trash,
			Signature: "scratch:xcode-build",
		})
	}
	return out
}

// isDerivedData recognises a folder xcodebuild wrote with -derivedDataPath.
func isDerivedData(p string) bool {
	isDir := func(name string) bool {
		st, err := os.Lstat(filepath.Join(p, name))
		return err == nil && st.IsDir()
	}
	st, err := os.Lstat(filepath.Join(p, "info.plist"))
	return err == nil && st.Mode().IsRegular() && isDir("Build") && isDir("ModuleCache.noindex")
}

func holds(of *OpenFiles, ofErr error, path string) (bool, int) {
	if ofErr != nil || of == nil {
		return true, 0 // fail closed
	}
	return of.Holds(path)
}

func inUseReason(pid int, ofErr error) string {
	if ofErr != nil {
		return "could not check open files, so it is kept"
	}
	return fmt.Sprintf("in use by a running process (pid %d)", pid)
}

// sizeWithBiggest sizes a folder and names its largest item, looking one level
// into a "scratchpad" child since that is where Claude writes.
func sizeWithBiggest(h *sys.Host, dir string) (total int64, biggest string, biggestSize int64) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if e.IsDir() && e.Name() == "scratchpad" {
			inner, _ := os.ReadDir(p)
			for _, c := range inner {
				n := entrySize(h, filepath.Join(p, c.Name()), c)
				total += n
				if n > biggestSize {
					biggest, biggestSize = c.Name(), n
				}
			}
			continue
		}
		n := entrySize(h, p, e)
		total += n
		if n > biggestSize {
			biggest, biggestSize = e.Name(), n
		}
	}
	return total, biggest, biggestSize
}

func entrySize(h *sys.Host, p string, e os.DirEntry) int64 {
	if e.IsDir() || e.Type().IsRegular() {
		return h.DirSize(p)
	}
	return 0
}

// IdleFor is how long ago anything in dir was last written.
func IdleFor(h *sys.Host, dir string) time.Duration {
	return h.Now().Sub(lastActivity(dir))
}

// lastActivity is the newest mtime of the folder and its first two levels.
// A deep walk would be exact but slow; writes almost always touch these.
func lastActivity(dir string) time.Time {
	var newest time.Time
	visit := func(p string) {
		if st, err := os.Stat(p); err == nil && st.ModTime().After(newest) {
			newest = st.ModTime()
		}
	}
	visit(dir)
	l1, _ := os.ReadDir(dir)
	for _, e := range l1 {
		p := filepath.Join(dir, e.Name())
		visit(p)
		if e.IsDir() {
			l2, _ := os.ReadDir(p)
			for _, e2 := range l2 {
				visit(filepath.Join(p, e2.Name()))
			}
		}
	}
	return newest
}
