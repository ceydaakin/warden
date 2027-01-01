package detect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ceydaakin/warden/internal/finding"
	"github.com/ceydaakin/warden/internal/sys"
)

const (
	repoIdleMin     = 7 * 24 * time.Hour
	depScanMaxDepth = 3
	// Per repo. One shared budget of 2000 ran out on a Mac with 134 repos
	// before it reached a single dependency folder (2027-01-01).
	depMaxDirsWalked = 5000
	depMaxEntries    = 1_000_000

	// NoFSMonitor stops git from running the core.fsmonitor command that a
	// repo's own config can name.
	NoFSMonitor = "core.fsmonitor=false"
)

// pythonManifests say what a virtualenv holds. Without one it was filled by
// hand and cannot be rebuilt.
var pythonManifests = []string{"requirements.txt", "pyproject.toml", "Pipfile", "setup.py"}

var depDirTools = map[string]string{
	"node_modules": "npm/pnpm/yarn install",
	"Pods":         "pod install",
	".venv":        "python/uv sync",
	"venv":         "python/uv sync",
	".next":        "next build",
	"target":       "cargo/mvn build",
	"build":        "gradle build",
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func hasNextConfig(parent string) bool {
	if fileExists(filepath.Join(parent, "package.json")) {
		return true
	}
	matches, _ := filepath.Glob(filepath.Join(parent, "next.config.*"))
	return len(matches) > 0
}

func hasDepMarker(depPath, repoRoot string) bool {
	parent := filepath.Dir(depPath)
	switch filepath.Base(depPath) {
	case "node_modules":
		return fileExists(filepath.Join(parent, "package.json")) || fileExists(filepath.Join(repoRoot, "package.json"))
	case "Pods":
		return fileExists(filepath.Join(parent, "Podfile"))
	case ".venv", "venv":
		if !fileExists(filepath.Join(depPath, "pyvenv.cfg")) {
			return false
		}
		for _, m := range pythonManifests {
			if fileExists(filepath.Join(parent, m)) || fileExists(filepath.Join(repoRoot, m)) {
				return true
			}
		}
		return false
	case ".next":
		return hasNextConfig(parent)
	case "target":
		return fileExists(filepath.Join(parent, "Cargo.toml")) || fileExists(filepath.Join(parent, "pom.xml"))
	case "build":
		return fileExists(filepath.Join(parent, "build.gradle")) || fileExists(filepath.Join(parent, "build.gradle.kts"))
	}
	return false
}

func isGitRepoDir(dir string) bool {
	_, err := os.Lstat(filepath.Join(dir, ".git"))
	return err == nil
}

// IsAllowedDepDir validates that resolvedPath is an allowlisted dependency or
// build directory strictly inside a git repository under roots, with its
// required build-tool/virtualenv marker file present.
func IsAllowedDepDir(roots []string, resolvedPath string) (repoRoot, relPath string, ok bool) {
	rp := filepath.Clean(resolvedPath)
	base := filepath.Base(rp)
	if _, known := depDirTools[base]; !known {
		return "", "", false
	}

	// Resolve allowed roots once.
	var resolvedRoots []string
	for _, r := range roots {
		if rr, err := filepath.EvalSymlinks(r); err == nil {
			resolvedRoots = append(resolvedRoots, filepath.Clean(rr))
		}
	}
	if len(resolvedRoots) == 0 {
		return "", "", false
	}

	// Walk up from parent to find the enclosing git repo strictly above rp.
	cur := filepath.Dir(rp)
	foundRepo := ""
	for {
		if filepath.Base(cur) == ".git" {
			return "", "", false
		}
		if isGitRepoDir(cur) {
			foundRepo = cur
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	if foundRepo == "" {
		return "", "", false
	}

	underRoot := false
	for _, rr := range resolvedRoots {
		if foundRepo == rr || strings.HasPrefix(foundRepo, rr+string(filepath.Separator)) {
			underRoot = true
			break
		}
	}
	if !underRoot {
		return "", "", false
	}

	rel, err := filepath.Rel(foundRepo, rp)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return "", "", false
	}
	// Never allow paths inside .git.
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		if part == ".git" {
			return "", "", false
		}
	}

	if !hasDepMarker(rp, foundRepo) {
		return "", "", false
	}
	return foundRepo, filepath.ToSlash(rel), true
}

// HasTrackedFiles reports whether git tracks any file under relPath in repoRoot.
func HasTrackedFiles(ctx context.Context, h *sys.Host, repoRoot, relPath string) (bool, error) {
	// :(literal) stops git from treating [id], *, ? in paths as glob magic.
	out, err := h.Run.Run(ctx, "git", "-C", repoRoot, "-c", NoFSMonitor, "ls-files", "--", ":(literal)"+relPath)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(out)) != "", nil
}

// collectGitRepos finds git repositories up to depth 2 under roots.
func collectGitRepos(roots []string, skip map[string]bool) []string {
	var repos []string
	seen := map[string]bool{}
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			p := filepath.Join(dir, e.Name())
			st, err := os.Lstat(p)
			if err != nil || st.Mode()&os.ModeSymlink != 0 {
				continue
			}
			rp := p
			if resolved, err := filepath.EvalSymlinks(p); err == nil {
				rp = resolved
			}
			if skip[p] || skip[rp] || seen[rp] {
				continue
			}
			if isGitRepoDir(p) {
				seen[rp] = true
				repos = append(repos, rp)
				continue
			}
			if depth > 1 {
				walk(p, depth-1)
			}
		}
	}
	for _, r := range roots {
		walk(r, worktreeScanDepth)
	}
	return repos
}

// repoActivityMaxEntries bounds the activity walk of one repo. It is a var so
// tests can lower it.
var repoActivityMaxEntries = 20000

// repoLastActivity estimates the latest modification time in repo using git
// metadata plus a bounded walk that skips dotfiles and dep dirs.
// A repo too big to check fully counts as active now, so it is never offered.
func repoLastActivity(repo string, now time.Time) time.Time {
	var newest time.Time
	visit := func(p string) {
		if st, err := os.Lstat(p); err == nil && st.ModTime().After(newest) {
			newest = st.ModTime()
		}
	}
	visit(repo)
	gitDir := filepath.Join(repo, ".git")
	if gd := linkedGitDir(repo); gd != "" {
		gitDir = gd
	}
	for _, g := range []string{"HEAD", "index", filepath.Join("logs", "HEAD")} {
		visit(filepath.Join(gitDir, g))
	}

	count := 0
	level := []string{repo}
	for len(level) > 0 {
		var next []string
		for _, dir := range level {
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if count >= repoActivityMaxEntries {
					return now
				}
				name := e.Name()
				if strings.HasPrefix(name, ".") {
					continue
				}
				if e.IsDir() {
					if _, isDep := depDirTools[name]; isDep {
						continue
					}
				}
				p := filepath.Join(dir, name)
				count++
				visit(p)
				if e.IsDir() && e.Type()&os.ModeSymlink == 0 {
					next = append(next, p)
				}
			}
		}
		level = next
	}
	return newest
}

// linkedGitDir returns the gitdir a linked worktree's .git file points at, or "".
func linkedGitDir(repo string) string {
	p := filepath.Join(repo, ".git")
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() {
		return ""
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	line, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	rest, ok := strings.CutPrefix(strings.TrimSpace(line), "gitdir:")
	if !ok {
		return ""
	}
	gd := strings.TrimSpace(rest)
	if !filepath.IsAbs(gd) {
		gd = filepath.Join(repo, gd)
	}
	return filepath.Clean(gd)
}

// containsGit reports whether anything in dir is a git checkout (pip keeps
// "-e git+..." ones in .venv/src), or whether that could not be ruled out.
func containsGit(dir string) bool {
	n := 0
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if n++; err != nil || d.Name() == ".git" || n > depMaxEntries {
			return errors.New("found or unknown")
		}
		return nil
	})
	return err != nil
}

// outermostRepo is the highest git repo around repoRoot that is still inside a
// project root: a server started there can use a nested repo's dependencies.
func outermostRepo(roots []string, repoRoot string) string {
	top := repoRoot
	inRoots := func(dir string) bool {
		for _, r := range roots {
			if underDir(dir, r) {
				return true
			}
		}
		return false
	}
	for dir := filepath.Dir(repoRoot); inRoots(dir) && dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		if isGitRepoDir(dir) {
			top = dir
		}
	}
	return top
}

// CheckDepDir decides whether a folder IsAllowedDepDir accepted may go now.
// The scan and the delete both ask it, so they apply the same rules.
func CheckDepDir(ctx context.Context, h *sys.Host, roots []string, repoRoot, rel string, of *OpenFiles, ofErr error) (finding.Status, string) {
	now := h.Now()
	if idle := now.Sub(repoLastActivity(repoRoot, now)); idle < repoIdleMin {
		return finding.Keep, "repo used " + humanAge(idle) + " ago"
	}
	// The whole repo, and any repo around it: a dev server runs from the root
	// and often holds nothing open inside node_modules.
	if held, pid := holds(of, ofErr, outermostRepo(roots, repoRoot)); held {
		return finding.InUse, inUseReason(pid, ofErr)
	}
	tracked, err := HasTrackedFiles(ctx, h, repoRoot, rel)
	switch {
	case err != nil:
		return finding.Keep, "could not verify git tracking; kept for safety"
	case tracked:
		return finding.Keep, "contains files tracked by git"
	case containsGit(filepath.Join(repoRoot, rel)):
		return finding.Keep, "may contain a git checkout with its own work"
	}
	return finding.Cleanable, ""
}

// findDepDirs lists folders in repo with a dependency folder's name.
func findDepDirs(repo string) []string {
	var found []string
	walked := 0
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if !e.IsDir() { // false for symlinks too
				continue
			}
			if walked++; walked > depMaxDirsWalked {
				return
			}
			p := filepath.Join(dir, e.Name())
			if _, ok := depDirTools[e.Name()]; ok {
				found = append(found, p) // never look inside one
			} else if !strings.HasPrefix(e.Name(), ".") && depth < depScanMaxDepth {
				walk(p, depth+1)
			}
		}
	}
	walk(repo, 1)
	return found
}

func depFindings(ctx context.Context, h *sys.Host, roots []string, skipWorktrees map[string]bool, of *OpenFiles, ofErr error) []finding.Finding {
	now := h.Now()
	var out []finding.Finding
	for _, repo := range collectGitRepos(roots, skipWorktrees) {
		if now.Sub(repoLastActivity(repo, now)) < repoIdleMin {
			continue
		}
		for _, p := range findDepDirs(repo) {
			// repoRoot can be a repo or worktree nested inside repo.
			repoRoot, rel, allowed := IsAllowedDepDir(roots, p)
			if !allowed {
				continue
			}
			idle := now.Sub(repoLastActivity(repoRoot, now))
			if idle < repoIdleMin {
				continue
			}
			size := h.DirSize(p)
			if size < cacheMinBytes {
				continue
			}
			name := filepath.Base(p)
			f := finding.Finding{
				ID:        finding.NewID(finding.Cache, p),
				Kind:      finding.Cache,
				Title:     filepath.Base(repoRoot) + "/" + rel,
				Reason:    fmt.Sprintf("repo idle %s; rebuilds with %s", humanAge(idle), depDirTools[name]),
				Target:    p,
				Bytes:     size,
				Status:    finding.Cleanable,
				Action:    finding.Delete,
				Signature: "cache:project-dep:" + name,
			}
			if st, why := CheckDepDir(ctx, h, roots, repoRoot, rel, of, ofErr); st != finding.Cleanable {
				f.Status, f.Reason = st, why
			}
			out = append(out, f)
		}
	}
	return out
}
