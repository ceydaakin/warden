package act

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ceydaakin/warden/internal/detect"
	"github.com/ceydaakin/warden/internal/finding"
	"github.com/ceydaakin/warden/internal/sys"
	"github.com/ceydaakin/warden/internal/systest"
)

var now = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

func emptyOpenFiles(t *testing.T) *detect.OpenFiles {
	t.Helper()
	of, err := detect.ReadOpenFiles(context.Background(), systest.Host(t.TempDir(), &systest.Runner{Outputs: map[string]string{
		"lsof -n -P -w -u 501 -Fn": "p1\nn/nothing/relevant\n",
	}}, now))
	if err != nil {
		t.Fatal(err)
	}
	return of
}

func newActor(t *testing.T, r *systest.Runner) (*Actor, string) {
	t.Helper()
	home, _ := filepath.EvalSymlinks(t.TempDir())
	h := systest.Host(home, r, now)
	return &Actor{H: h, BackupDir: filepath.Join(home, "backups"), Signal: func(int, syscall.Signal) error { return nil }}, home
}

func mkdir(t *testing.T, p string) string {
	t.Helper()
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p, "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func mustRefuse(t *testing.T, r Result) {
	t.Helper()
	if r.OK || !strings.Contains(r.Error, "refused") {
		t.Fatalf("want refusal, got %+v", r)
	}
}

func TestDeleteOnlyKnownCaches(t *testing.T) {
	a, home := newActor(t, &systest.Runner{})
	of := emptyOpenFiles(t)
	cache := mkdir(t, filepath.Join(home, ".gradle", "caches"))
	docs := mkdir(t, filepath.Join(home, "Documents"))

	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: docs}, of, nil))
	if _, err := os.Stat(docs); err != nil {
		t.Fatal("Documents was touched")
	}
	// A symlinked cache that points at Documents is refused too.
	npm := filepath.Join(home, ".npm")
	_ = os.MkdirAll(npm, 0o755)
	if err := os.Symlink(docs, filepath.Join(npm, "_cacache")); err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: filepath.Join(npm, "_cacache")}, of, nil))
	if _, err := os.Stat(filepath.Join(docs, "f")); err != nil {
		t.Fatal("symlink target was deleted")
	}

	r := a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: cache}, of, nil)
	if !r.OK {
		t.Fatalf("real cache delete failed: %+v", r)
	}
	if _, err := os.Stat(cache); !os.IsNotExist(err) {
		t.Fatal("cache still there")
	}
}

func TestInUseAndUnknownAreRefused(t *testing.T) {
	a, home := newActor(t, &systest.Runner{})
	cache := mkdir(t, filepath.Join(home, ".gradle", "caches"))
	held, _ := detect.ReadOpenFiles(context.Background(), systest.Host(home, &systest.Runner{Outputs: map[string]string{
		"lsof -n -P -w -u 501 -Fn": "p77\nn" + filepath.Join(cache, "f") + "\n",
	}}, now))
	f := finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: cache}
	mustRefuse(t, a.Apply(context.Background(), f, held, nil))
	mustRefuse(t, a.Apply(context.Background(), f, nil, detect.ErrNoOpenFiles))
	f.Status = finding.Keep
	mustRefuse(t, a.Apply(context.Background(), f, emptyOpenFiles(t), nil))
	if _, err := os.Stat(cache); err != nil {
		t.Fatal("cache was deleted despite refusal")
	}
}

func TestTrashOnlyInsideClaudeTmp(t *testing.T) {
	r := &systest.Runner{Fallback: sys.Exec{}}
	a, home := newActor(t, r)
	of := emptyOpenFiles(t)
	mkdir(t, a.H.ClaudeTmp())
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Trash, Target: a.H.ClaudeTmp()}, of, nil))
	other := mkdir(t, filepath.Join(home, "Projects", "x"))
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Trash, Target: other}, of, nil))
	escape := filepath.Join(a.H.ClaudeTmp(), "s", "..", "..", "Projects", "x")
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Trash, Target: escape}, of, nil))
}

func TestKillChecksIdentity(t *testing.T) {
	r := &systest.Runner{Outputs: map[string]string{
		"ps -o uid=,args= -p 42": "  501 node  firebase emulators:start\n",
		"ps -o uid=,args= -p 43": "  0 node firebase emulators:start\n",
		"ps -Ao pid=,ppid=,uid=": "42 1 501\n50 42 501\n51 50 501\n52 42 0\n60 1 501\n",
	}, Errors: map[string]error{"ps -o uid=,args= -p 44": errors.New("exit 1")}}
	a, _ := newActor(t, r)
	var killed []int
	a.Signal = func(pid int, sig syscall.Signal) error {
		killed = append(killed, pid)
		if sig != syscall.SIGTERM {
			t.Errorf("signal %v, want SIGTERM", sig)
		}
		return nil
	}
	f := func(pid int, args string) finding.Finding {
		return finding.Finding{Status: finding.Cleanable, Action: finding.Kill, PID: pid, Args: args}
	}
	mustRefuse(t, a.Apply(context.Background(), f(42, "node something-else"), nil, nil))           // pid reused
	mustRefuse(t, a.Apply(context.Background(), f(43, "node firebase emulators:start"), nil, nil)) // root
	mustRefuse(t, a.Apply(context.Background(), f(44, "x"), nil, nil))                             // gone
	if r := a.Apply(context.Background(), f(42, "node firebase emulators:start"), nil, nil); !r.OK {
		t.Fatalf("same process should be stopped: %+v", r)
	}
	// Parent first, then its own-user descendants; root's child 52 and the
	// unrelated 60 are left alone.
	if fmt.Sprint(killed) != "[42 50 51]" {
		t.Fatalf("killed %v, want [42 50 51]", killed)
	}
}

func TestDockerStopOnlyTestContainers(t *testing.T) {
	r := &systest.Runner{Outputs: map[string]string{"docker stop app-mongo-test": "app-mongo-test"}}
	a, _ := newActor(t, r)
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.DockerStop, Target: "prod-db"}, nil, nil))
	if res := a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.DockerStop, Target: "app-mongo-test"}, nil, nil); !res.OK {
		t.Fatalf("%+v", res)
	}
	if r.Called("docker stop prod-db") != 0 {
		t.Fatal("non-test container was stopped")
	}
}

// Real git: a pushed worktree with uncommitted work is backed up then removed;
// one with an unpushed commit is refused and left in place.
func TestWorktreeRemoveRealGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	a, home := newActor(t, &systest.Runner{Fallback: sys.Exec{}})
	root := filepath.Join(home, "GitHub")
	a.Roots = []string{root}
	run := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	remote := filepath.Join(home, "remote.git")
	main := filepath.Join(root, "app")
	_ = os.MkdirAll(main, 0o755)
	run(home, "init", "-q", "--bare", "-b", "main", remote)
	run(main, "init", "-q", "-b", "main")
	run(main, "remote", "add", "origin", remote)
	_ = os.WriteFile(filepath.Join(main, "a.txt"), []byte("a\n"), 0o644)
	run(main, "add", ".")
	run(main, "commit", "-qm", "init")
	run(main, "push", "-q", "-u", "origin", "main")

	pushed := filepath.Join(root, "app-pushed")
	run(main, "worktree", "add", "-q", "-b", "feat/pushed", pushed)
	run(pushed, "push", "-q", "-u", "origin", "feat/pushed")
	_ = os.WriteFile(filepath.Join(pushed, "a.txt"), []byte("changed\n"), 0o644)
	_ = os.WriteFile(filepath.Join(pushed, "new.txt"), []byte("new\n"), 0o644)

	unpushed := filepath.Join(root, "app-unpushed")
	run(main, "worktree", "add", "-q", "-b", "feat/unpushed", unpushed)
	run(unpushed, "push", "-q", "-u", "origin", "feat/unpushed")
	_ = os.WriteFile(filepath.Join(unpushed, "b.txt"), []byte("b\n"), 0o644)
	run(unpushed, "add", ".")
	run(unpushed, "commit", "-qm", "local only")

	of := emptyOpenFiles(t)
	res := a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.WorktreeRemove, Target: unpushed}, of, nil)
	mustRefuse(t, res)
	if _, err := os.Stat(unpushed); err != nil {
		t.Fatal("worktree with unpushed commit was removed")
	}

	res = a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.WorktreeRemove, Target: pushed}, of, nil)
	if !res.OK {
		t.Fatalf("pushed worktree: %+v", res)
	}
	if _, err := os.Stat(pushed); !os.IsNotExist(err) {
		t.Fatal("worktree folder still there")
	}
	patch, err := os.ReadFile(filepath.Join(res.Backup, "uncommitted.patch"))
	if err != nil || !strings.Contains(string(patch), "+changed") {
		t.Fatalf("patch backup missing: %v %q", err, patch)
	}
	if _, err := os.Stat(filepath.Join(res.Backup, "untracked.tgz")); err != nil {
		t.Fatal("untracked backup missing")
	}
	// The main repo itself is never a removal target.
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.WorktreeRemove, Target: main}, of, nil))
}

// Nested worktrees (GitHub/org/wt) and leftovers outside the root whose main
// repo is still inside it are allowed; a worktree of some other repo is not.
func TestWorktreeRemoveNestedAndListed(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	a, home := newActor(t, &systest.Runner{Fallback: sys.Exec{}})
	root := filepath.Join(home, "GitHub")
	a.Roots = []string{root}
	run := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	remote := filepath.Join(home, "remote.git")
	main := filepath.Join(root, "org", "app")
	_ = os.MkdirAll(main, 0o755)
	run(home, "init", "-q", "--bare", "-b", "main", remote)
	run(main, "init", "-q", "-b", "main")
	run(main, "remote", "add", "origin", remote)
	_ = os.WriteFile(filepath.Join(main, "a.txt"), []byte("a\n"), 0o644)
	run(main, "add", ".")
	run(main, "commit", "-qm", "init")
	run(main, "push", "-q", "-u", "origin", "main")

	nested := filepath.Join(root, "org", "app-feat")
	run(main, "worktree", "add", "-q", "-b", "feat/nested", nested)
	run(nested, "push", "-q", "-u", "origin", "feat/nested")

	outside := filepath.Join(home, "tmp-wt")
	run(main, "worktree", "add", "-q", "-b", "feat/out", outside)
	run(outside, "push", "-q", "-u", "origin", "feat/out")

	otherMain := filepath.Join(home, "other")
	_ = os.MkdirAll(otherMain, 0o755)
	otherRemote := filepath.Join(home, "other-remote.git")
	run(home, "init", "-q", "--bare", "-b", "main", otherRemote)
	run(otherMain, "init", "-q", "-b", "main")
	run(otherMain, "remote", "add", "origin", otherRemote)
	_ = os.WriteFile(filepath.Join(otherMain, "b.txt"), []byte("b\n"), 0o644)
	run(otherMain, "add", ".")
	run(otherMain, "commit", "-qm", "init")
	run(otherMain, "push", "-q", "-u", "origin", "main")
	stray := filepath.Join(home, "stray-wt")
	run(otherMain, "worktree", "add", "-q", "-b", "feat/stray", stray)
	run(stray, "push", "-q", "-u", "origin", "feat/stray")

	of := emptyOpenFiles(t)
	f := func(p string) finding.Finding {
		return finding.Finding{Status: finding.Cleanable, Action: finding.WorktreeRemove, Target: p}
	}
	if res := a.Apply(context.Background(), f(nested), of, nil); !res.OK {
		t.Fatalf("nested worktree: %+v", res)
	}
	if res := a.Apply(context.Background(), f(outside), of, nil); !res.OK {
		t.Fatalf("listed leftover: %+v", res)
	}
	res := a.Apply(context.Background(), f(stray), of, nil)
	mustRefuse(t, res)
	if !strings.Contains(res.Error, "project root") {
		t.Fatalf("stray refuse = %q, want project-root allowlist", res.Error)
	}
	if _, err := os.Stat(stray); err != nil {
		t.Fatal("unrelated worktree was removed")
	}
}

// Go's module cache is read-only on purpose (0555 folders), so a plain
// RemoveAll fails on it. Found 2026-12-11: 7 GB that warden could not offer.
func TestDeleteReadOnlyGoModCache(t *testing.T) {
	a, home := newActor(t, &systest.Runner{})
	mod := mkdir(t, filepath.Join(home, "go", "pkg", "mod", "example.com", "m@v1.0.0"))
	for _, d := range []string{mod, filepath.Dir(mod), filepath.Dir(filepath.Dir(mod))} {
		if err := os.Chmod(d, 0o555); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(home, "go", "pkg", "mod")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", home).Run() })
	r := a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: target}, emptyOpenFiles(t), nil)
	if !r.OK {
		t.Fatalf("read-only cache delete failed: %+v", r)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("go module cache still there")
	}
}

// makeDirsWritable never reaches outside the cache through a symlink.
func TestMakeDirsWritableStaysInside(t *testing.T) {
	root := t.TempDir()
	outside := mkdir(t, filepath.Join(root, "outside"))
	cache := mkdir(t, filepath.Join(root, "cache", "sub"))
	if err := os.Symlink(outside, filepath.Join(cache, "link")); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{outside, cache} {
		if err := os.Chmod(d, 0o555); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", root).Run() })
	if err := makeDirsWritable(filepath.Join(root, "cache")); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(outside); st.Mode().Perm() != 0o555 {
		t.Fatalf("outside folder became %v", st.Mode().Perm())
	}
	if st, _ := os.Stat(cache); st.Mode().Perm()&0o200 == 0 {
		t.Fatal("cache folder not made writable")
	}
}
