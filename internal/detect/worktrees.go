package detect

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ceydaakin/warden/internal/finding"
	"github.com/ceydaakin/warden/internal/sys"
)

// Rules for git worktrees. On 2026-12-05, 27 stale worktrees of one repo held
// 16 GB; the ones touched in the last 3 days were still being worked on.
const (
	worktreeMinIdle    = 3 * 24 * time.Hour
	openPRStaleAfter   = 14 * 24 * time.Hour
	worktreeConcurrent = 4
)

type worktreeInfo struct {
	Path, Branch, Repo string
	Dirty, Untracked   int
	Unpushed           int // -1: no upstream
	OnRemote           bool
	LastCommit         time.Time
	PRState            string // OPEN, MERGED, CLOSED or ""
}

// worktreeDirs finds linked worktrees (".git" is a file) directly under roots.
func worktreeDirs(roots []string) []string {
	var dirs []string
	for _, r := range roots {
		entries, _ := os.ReadDir(r)
		for _, e := range entries {
			p := filepath.Join(r, e.Name())
			if st, err := os.Lstat(filepath.Join(p, ".git")); err == nil && st.Mode().IsRegular() {
				dirs = append(dirs, p)
			}
		}
	}
	return dirs
}

func worktreeFindings(ctx context.Context, h *sys.Host, roots []string, of *OpenFiles, ofErr error) []finding.Finding {
	dirs := worktreeDirs(roots)
	infos := make([]worktreeInfo, len(dirs))
	sem := make(chan struct{}, worktreeConcurrent)
	var wg sync.WaitGroup
	for i, d := range dirs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			infos[i] = readWorktree(ctx, h, d)
		}()
	}
	wg.Wait()

	prs := prStates(ctx, h, infos)
	var out []finding.Finding
	for _, w := range infos {
		if m, ok := prs[w.Repo]; ok {
			w.PRState = m[w.Branch]
		}
		f := classifyWorktree(w, h.Now())
		if held, pid := holds(of, ofErr, w.Path); held && f.Status == finding.Cleanable {
			f.Status, f.Reason = finding.InUse, inUseReason(pid, ofErr)
		}
		if f.Status == finding.Cleanable {
			f.Bytes = h.DirSize(w.Path)
		}
		out = append(out, f)
	}
	return out
}

// classifyWorktree holds the decision rules; pure, so tests cover each branch.
func classifyWorktree(w worktreeInfo, now time.Time) finding.Finding {
	f := finding.Finding{
		ID:        finding.NewID(finding.Worktree, w.Path),
		Kind:      finding.Worktree,
		Title:     "Worktree " + filepath.Base(w.Path),
		Target:    w.Path,
		Action:    finding.WorktreeRemove,
		Signature: "worktree",
		Status:    finding.Keep,
	}
	if w.Branch != "" && w.Branch != "HEAD" {
		f.Title += " (" + w.Branch + ")"
	}
	idle := now.Sub(w.LastCommit)
	switch {
	case w.Unpushed > 0:
		f.Reason = fmt.Sprintf("%d commits not pushed", w.Unpushed)
		return f
	case w.Unpushed < 0 && !w.OnRemote:
		f.Reason = "commits not on the remote"
		return f
	case idle < worktreeMinIdle:
		f.Reason = "last commit " + humanAge(idle) + " ago"
		return f
	case w.PRState == "OPEN" && idle < openPRStaleAfter:
		f.Reason = "open PR, last commit " + humanAge(idle) + " ago"
		return f
	}
	f.Status = finding.Cleanable
	switch w.PRState {
	case "MERGED":
		f.Reason = "PR merged"
	case "CLOSED":
		f.Reason = "PR closed"
	case "OPEN":
		f.Reason = "open PR, idle " + humanAge(idle)
	default:
		if w.Branch == "HEAD" {
			f.Reason = "detached at a commit already on the remote, idle " + humanAge(idle)
		} else {
			f.Reason = "pushed, idle " + humanAge(idle)
		}
	}
	if n := w.Dirty + w.Untracked; n > 0 {
		noun := "files"
		if n == 1 {
			noun = "file"
		}
		f.Reason += fmt.Sprintf(", %d uncommitted %s will be backed up first", n, noun)
	}
	return f
}

func readWorktree(ctx context.Context, h *sys.Host, dir string) worktreeInfo {
	w := worktreeInfo{Path: dir, Unpushed: -1}
	git := func(args ...string) (string, error) {
		out, err := h.Run.Run(ctx, "git", append([]string{"-C", dir}, args...)...)
		return strings.TrimSpace(string(out)), err
	}
	w.Branch, _ = git("rev-parse", "--abbrev-ref", "HEAD")
	if st, err := git("status", "--porcelain"); err == nil {
		for _, l := range strings.Split(st, "\n") {
			switch {
			case l == "":
			case strings.HasPrefix(l, "??"):
				w.Untracked++
			default:
				w.Dirty++
			}
		}
	}
	if n, err := git("rev-list", "--count", "@{u}..HEAD"); err == nil {
		w.Unpushed, _ = strconv.Atoi(n)
	}
	if r, err := git("branch", "-r", "--contains", "HEAD"); err == nil && r != "" {
		w.OnRemote = true
	}
	if ts, err := git("log", "-1", "--format=%ct"); err == nil {
		if sec, err := strconv.ParseInt(ts, 10, 64); err == nil {
			w.LastCommit = time.Unix(sec, 0)
		}
	}
	if u, err := git("remote", "get-url", "origin"); err == nil {
		w.Repo = githubRepo(u)
	}
	return w
}

// githubRepo returns "owner/name" for a GitHub remote URL, or "".
func githubRepo(remote string) string {
	var path string
	if rest, ok := strings.CutPrefix(remote, "git@github.com:"); ok {
		path = rest
	} else if u, err := url.Parse(remote); err == nil && u.Host == "github.com" {
		path = strings.TrimPrefix(u.Path, "/")
	}
	path = strings.TrimSuffix(path, ".git")
	if strings.Count(path, "/") != 1 {
		return ""
	}
	return path
}

// prStates asks gh once per repo for branch -> newest PR state. Without gh
// (or offline) the map is empty and worktrees fall back to the git-only rules.
func prStates(ctx context.Context, h *sys.Host, infos []worktreeInfo) map[string]map[string]string {
	res := map[string]map[string]string{}
	if !h.Has("gh") {
		return res
	}
	for _, w := range infos {
		if w.Repo == "" {
			continue
		}
		if _, done := res[w.Repo]; done {
			continue
		}
		res[w.Repo] = map[string]string{}
		out, err := h.Run.Run(ctx, "gh", "pr", "list", "-R", w.Repo, "--state", "all", "--limit", "500", "--json", "headRefName,state")
		if err != nil {
			continue
		}
		var prs []struct{ HeadRefName, State string }
		if json.Unmarshal(out, &prs) != nil {
			continue
		}
		for _, p := range prs { // newest first
			if _, seen := res[w.Repo][p.HeadRefName]; !seen {
				res[w.Repo][p.HeadRefName] = p.State
			}
		}
	}
	return res
}
