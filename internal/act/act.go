package act

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ceydaakin/warden/internal/detect"
	"github.com/ceydaakin/warden/internal/finding"
	"github.com/ceydaakin/warden/internal/sys"
)

type Result struct {
	Time   time.Time      `json:"time"`
	ID     string         `json:"id"`
	Kind   finding.Kind   `json:"kind"`
	Title  string         `json:"title"`
	Action finding.Action `json:"action"`
	Target string         `json:"target"`
	Bytes  int64          `json:"bytes"`
	OK     bool           `json:"ok"`
	DryRun bool           `json:"dry_run,omitempty"`
	Error  string         `json:"error,omitempty"`
	Backup string         `json:"backup,omitempty"`
}

type Actor struct {
	H         *sys.Host
	Roots     []string // worktree roots
	BackupDir string
	DryRun    bool
	// Signal is the kill seam; tests replace it.
	Signal func(pid int, sig syscall.Signal) error
}

// Apply cleans one finding. of/ofErr must come from a fresh lsof taken just
// before the call, not from the scan the user picked from.
func (a *Actor) Apply(ctx context.Context, f finding.Finding, of *detect.OpenFiles, ofErr error) Result {
	r := Result{Time: a.H.Now(), ID: f.ID, Kind: f.Kind, Title: f.Title, Action: f.Action, Target: f.Target, Bytes: f.Bytes, DryRun: a.DryRun}
	backup, err := a.apply(ctx, f, of, ofErr)
	r.Backup = backup
	if err != nil {
		r.Error = err.Error()
	} else {
		r.OK = true
	}
	return r
}

func (a *Actor) apply(ctx context.Context, f finding.Finding, of *detect.OpenFiles, ofErr error) (string, error) {
	if f.Status != finding.Cleanable {
		return "", refuse("%s is %s", f.Title, f.Status)
	}
	switch f.Action {
	case finding.Kill:
		return "", a.kill(ctx, f)
	case finding.DockerStop:
		if !detect.ThrowawayName(f.Target) {
			return "", refuse("container %s is not a test container", f.Target)
		}
		if a.DryRun {
			return "", nil
		}
		_, err := a.H.Run.Run(ctx, "docker", "stop", f.Target)
		return "", err
	case finding.Delete, finding.Trash, finding.WorktreeRemove:
		if err := allowedPath(a.H, a.Roots, f.Action, f.Target); err != nil {
			return "", err
		}
		if err := notHeld(of, ofErr, f.Target); err != nil {
			return "", err
		}
		switch f.Action {
		case finding.Delete:
			if a.DryRun {
				return "", nil
			}
			return "", removeAll(f.Target)
		case finding.Trash:
			if a.DryRun {
				return "", nil
			}
			return "", a.trash(ctx, f.Target)
		default:
			return a.removeWorktree(ctx, f.Target)
		}
	}
	return "", refuse("unknown action %q", f.Action)
}

// kill re-reads the process and sends SIGTERM only if it is still the same
// one: same uid, same command line, still a known dev tool.
func (a *Actor) kill(ctx context.Context, f finding.Finding) error {
	out, err := a.H.Run.Run(ctx, "ps", "-o", "uid=,args=", "-p", strconv.Itoa(f.PID))
	if err != nil {
		return refuse("pid %d is no longer running", f.PID)
	}
	fields := strings.Fields(string(out)) // same normalising as detect's ps parser
	if len(fields) < 2 {
		return refuse("pid %d is no longer running", f.PID)
	}
	uid, err := strconv.Atoi(fields[0])
	switch {
	case err != nil || uid != a.H.UID:
		return refuse("pid %d belongs to another user", f.PID)
	case strings.Join(fields[1:], " ") != f.Args:
		return refuse("pid %d is now a different program", f.PID)
	}
	if a.DryRun {
		return nil
	}
	// Children first read, parent signalled first: the parent gets the chance
	// to shut its children down; any it leaves (e.g. the Firebase emulator's
	// Java processes) get their own SIGTERM.
	children := a.ownDescendants(ctx, f.PID)
	if err := a.Signal(f.PID, syscall.SIGTERM); err != nil {
		return err
	}
	for _, c := range children {
		_ = a.Signal(c, syscall.SIGTERM) // may already have exited with its parent
	}
	return nil
}

// ownDescendants lists every process below pid that belongs to this user.
func (a *Actor) ownDescendants(ctx context.Context, pid int) []int {
	out, err := a.H.Run.Run(ctx, "ps", "-Ao", "pid=,ppid=,uid=")
	if err != nil {
		return nil
	}
	children := map[int][]int{}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		c, e1 := strconv.Atoi(f[0])
		p, e2 := strconv.Atoi(f[1])
		u, e3 := strconv.Atoi(f[2])
		if e1 == nil && e2 == nil && e3 == nil && u == a.H.UID {
			children[p] = append(children[p], c)
		}
	}
	var tree []int
	queue := []int{pid}
	for len(queue) > 0 {
		next := children[queue[0]]
		queue = append(queue[1:], next...)
		tree = append(tree, next...)
	}
	return tree
}

// removeAll deletes a folder even when it holds read-only folders, as Go's
// module cache does (0555 on purpose). Owner write is added first.
func removeAll(p string) error {
	_ = filepath.WalkDir(p, func(q string, d os.DirEntry, err error) error {
		if err == nil && d.IsDir() && d.Type()&os.ModeSymlink == 0 {
			if info, err := d.Info(); err == nil && info.Mode().Perm()&0o200 == 0 {
				_ = os.Chmod(q, info.Mode().Perm()|0o200)
			}
		}
		return nil
	})
	return os.RemoveAll(p)
}

func (a *Actor) trash(ctx context.Context, p string) error {
	if _, err := os.Stat("/usr/bin/trash"); err == nil {
		_, err := a.H.Run.Run(ctx, "/usr/bin/trash", p)
		return err
	}
	dest := filepath.Join(a.H.Home, ".Trash", filepath.Base(p)+"-"+a.H.Now().Format("150405"))
	return os.Rename(p, dest)
}

// removeWorktree backs up uncommitted work, re-checks that every commit is on
// the remote, then lets git remove the worktree (the branch stays).
func (a *Actor) removeWorktree(ctx context.Context, p string) (string, error) {
	git := func(dir string, args ...string) ([]byte, error) {
		return a.H.Run.Run(ctx, "git", append([]string{"-C", dir}, args...)...)
	}
	if n, err := git(p, "rev-list", "--count", "@{u}..HEAD"); err == nil {
		if c, _ := strconv.Atoi(strings.TrimSpace(string(n))); c > 0 {
			return "", refuse("%s has %d unpushed commits", p, c)
		}
	} else if r, err := git(p, "branch", "-r", "--contains", "HEAD"); err != nil || strings.TrimSpace(string(r)) == "" {
		return "", refuse("%s has commits that are not on the remote", p)
	}
	common, err := git(p, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return "", refuse("cannot find the main repository of %s", p)
	}
	main := filepath.Dir(strings.TrimSpace(string(common)))
	if a.DryRun {
		return "", nil
	}
	backup, err := a.backupWorktree(ctx, p)
	if err != nil {
		return "", refuse("backup failed, nothing removed: %v", err)
	}
	if _, err := git(main, "worktree", "remove", "--force", p); err != nil {
		return backup, err
	}
	return backup, nil
}

// backupWorktree writes the uncommitted diff and untracked files. It returns
// "" when there was nothing to keep.
func (a *Actor) backupWorktree(ctx context.Context, p string) (string, error) {
	diff, err := a.H.Run.Run(ctx, "git", "-C", p, "diff", "HEAD")
	if err != nil {
		return "", err
	}
	untracked, err := a.H.Run.Run(ctx, "git", "-C", p, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return "", err
	}
	files := strings.FieldsFunc(string(untracked), func(r rune) bool { return r == 0 })
	if len(diff) == 0 && len(files) == 0 {
		return "", nil
	}
	dir := filepath.Join(a.BackupDir, a.H.Now().Format("2006-01-02"), filepath.Base(p))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if len(diff) > 0 {
		if err := os.WriteFile(filepath.Join(dir, "uncommitted.patch"), diff, 0o600); err != nil {
			return "", err
		}
	}
	if len(files) > 0 {
		args := append([]string{"-czf", filepath.Join(dir, "untracked.tgz"), "-C", p, "--"}, files...)
		if _, err := a.H.Run.Run(ctx, "tar", args...); err != nil {
			return "", err
		}
	}
	return dir, nil
}
