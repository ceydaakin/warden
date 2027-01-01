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

// ageTree makes everything under p older than any idle rule.
func ageTree(t *testing.T, p string) {
	t.Helper()
	old := now.Add(-30 * 24 * time.Hour)
	if err := filepath.WalkDir(p, func(q string, _ os.DirEntry, _ error) error { return os.Chtimes(q, old, old) }); err != nil {
		t.Fatal(err)
	}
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

func TestDeleteTempCachesAndProcessGuards(t *testing.T) {
	psKey := "ps -Ao pid=,ppid=,uid=,etime=,rss=,args="
	r := &systest.Runner{Outputs: map[string]string{
		psKey: "100 1 501 01:00:00 1000 /usr/bin/zsh\n",
	}}
	a, home := newActor(t, r)
	of := emptyOpenFiles(t)

	// Bazel cache with read-only 0555 subdirectory.
	bazel := filepath.Join(a.H.VarTmp(), "_bazel_testuser")
	ro := mkdir(t, filepath.Join(bazel, "execroot", "sub"))
	_ = os.Chmod(ro, 0o555)
	_ = os.Chmod(filepath.Dir(ro), 0o555)
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", home).Run() })

	// Refused while bazel is running.
	r.Outputs[psKey] = "201 1 501 00:05:00 1000 bazel(repo) -Xmx2g\n"
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: bazel}, of, nil))

	// Refused when ps fails (fail closed).
	delete(r.Outputs, psKey)
	r.Errors = map[string]error{psKey: errors.New("ps failed")}
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: bazel}, of, nil))

	// Allowed when ps succeeds and bazel is not running.
	r.Errors = nil
	r.Outputs[psKey] = "100 1 501 01:00:00 1000 /usr/bin/zsh\n"
	if res := a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: bazel}, of, nil); !res.OK {
		t.Fatalf("bazel delete failed: %+v", res)
	}
	if _, err := os.Stat(bazel); !os.IsNotExist(err) {
		t.Fatal("bazel cache still exists")
	}

	// Cursor sandbox cache: refused while Cursor.app running, allowed when stopped.
	cursor := mkdir(t, filepath.Join(a.H.UserTmp(), "cursor-sandbox-cache"))
	r.Outputs[psKey] = "301 1 501 00:10:00 1000 /Applications/Cursor.app/Contents/MacOS/Cursor\n"
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: cursor}, of, nil))
	r.Outputs[psKey] = "100 1 501 01:00:00 1000 /usr/bin/zsh\n"
	if res := a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: cursor}, of, nil); !res.OK {
		t.Fatalf("cursor sandbox delete failed: %+v", res)
	}

	// go-build* direct child allowed; nested sub, arbitrary dir, symlink, bad username refused.
	goDir := mkdir(t, filepath.Join(a.H.UserTmp(), "go-build999"))
	goSub := mkdir(t, filepath.Join(goDir, "sub"))
	// Written to since the scan: refused until it is idle again.
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: goDir}, of, nil))
	ageTree(t, goDir)
	other := mkdir(t, filepath.Join(a.H.UserTmp(), "other-dir"))
	docs := mkdir(t, filepath.Join(home, "Documents"))
	link := filepath.Join(a.H.UserTmp(), "go-build-link")
	_ = os.Symlink(docs, link)

	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: goSub}, of, nil))
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: other}, of, nil))
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: link}, of, nil))
	if res := a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: goDir}, of, nil); !res.OK {
		t.Fatalf("go-build delete failed: %+v", res)
	}
	if _, err := os.Stat(docs); err != nil {
		t.Fatal("symlink target Documents touched")
	}

	// Unsafe username refuses bazel path.
	a.H.User = "../evil"
	evil := mkdir(t, filepath.Join(a.H.VarTmp(), "_bazel_.."))
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: evil}, of, nil))

	// Regular file matching go-build* must be refused (directories only).
	a.H.User = "testuser"
	goFile := filepath.Join(a.H.UserTmp(), "go-build-file")
	_ = os.WriteFile(goFile, []byte("keep"), 0o644)
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: goFile}, of, nil))
	if _, err := os.Stat(goFile); err != nil {
		t.Fatal("regular file go-build-file was deleted")
	}

	// Symlinked allowlist entry pointing to ~/Documents must NOT allow deleting ~/Documents directly.
	_ = os.Symlink(docs, filepath.Join(a.H.VarTmp(), "_bazel_testuser"))
	_ = os.Symlink(docs, filepath.Join(a.H.UserTmp(), "cursor-sandbox-cache"))
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: docs}, of, nil))
	if _, err := os.Stat(filepath.Join(docs, "f")); err != nil {
		t.Fatal("Documents deleted via symlinked allowlist target")
	}
}

func TestDockerPruneActions(t *testing.T) {
	r := &systest.Runner{Outputs: map[string]string{
		"docker image prune -a -f":   "Total reclaimed space: 10GB\n",
		"docker builder prune -a -f": "Total: 1.5GB\n",
	}}
	a, _ := newActor(t, r)
	epKey := "docker context inspect --format {{.Endpoints.docker.Host}}"
	r.Outputs[epKey] = "tcp://10.0.0.9:2375\n"
	for target, action := range map[string]finding.Action{"docker:images": finding.DockerImagePrune, "docker:build-cache": finding.DockerBuilderPrune} {
		mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: action, Target: target}, nil, nil))
	}
	r.Outputs[epKey] = "unix:///var/run/docker.sock\n"

	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.DockerImagePrune, Target: "docker:volumes"}, nil, nil))
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.DockerImagePrune, Target: ""}, nil, nil))
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.DockerBuilderPrune, Target: "docker:images"}, nil, nil))

	a.DryRun = true
	if res := a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.DockerImagePrune, Target: "docker:images"}, nil, nil); !res.OK {
		t.Fatalf("dry run image prune failed: %+v", res)
	}
	if r.Called("docker image") != 0 {
		t.Fatal("dry run pruned")
	}

	a.DryRun = false
	if res := a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.DockerImagePrune, Target: "docker:images"}, nil, nil); !res.OK {
		t.Fatalf("image prune failed: %+v", res)
	}
	if res := a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.DockerBuilderPrune, Target: "docker:build-cache"}, nil, nil); !res.OK {
		t.Fatalf("builder prune failed: %+v", res)
	}
	if r.Called("docker image prune -a -f") != 1 || r.Called("docker builder prune -a -f") != 1 {
		t.Fatalf("unexpected docker calls: %v", r.Calls)
	}
}

func TestSimRuntimeDeleteGuard(t *testing.T) {
	uNewest := "11111111-1111-1111-1111-111111111111"
	uBooted := "22222222-2222-2222-2222-222222222222"
	uOld := "33333333-3333-3333-3333-333333333333"
	mountOld := "/private/var/run/com.apple.security.cryptexd/mnt/com.apple.iPhoneOS.SimulatorRuntime-v24.2"

	runtimesJSON := `{
		"` + uNewest + `": {"identifier":"` + uNewest + `","platformIdentifier":"com.apple.platform.iphonesimulator","runtimeIdentifier":"com.apple.CoreSimulator.SimRuntime.iOS-27-10","version":"27.10","build":"24D10","mountPath":"","sizeBytes":9000000000,"state":"Ready","deletable":true},
		"` + uBooted + `": {"identifier":"` + uBooted + `","platformIdentifier":"com.apple.platform.iphonesimulator","runtimeIdentifier":"com.apple.CoreSimulator.SimRuntime.iOS-27-3","version":"27.3","build":"24C64","mountPath":"","sizeBytes":8900000000,"state":"Ready","deletable":true},
		"` + uOld + `":    {"identifier":"` + uOld + `","platformIdentifier":"com.apple.platform.iphonesimulator","runtimeIdentifier":"com.apple.CoreSimulator.SimRuntime.iOS-27-2","version":"27.2","build":"24B8117","mountPath":"` + mountOld + `","sizeBytes":8200000000,"state":"Ready","deletable":true}
	}`
	bootedJSON := `{"devices":{"com.apple.CoreSimulator.SimRuntime.iOS-27-3":[{"udid":"dev-1","state":"Booted"}]}}`

	r := &systest.Runner{Outputs: map[string]string{
		"xcrun simctl runtime list -j":        runtimesJSON,
		"xcrun simctl list devices booted -j": bootedJSON,
		"xcrun simctl runtime delete " + uOld: "Deleted\n",
	}}
	a, home := newActor(t, r)
	of := emptyOpenFiles(t)

	// Non-UUID targets refused.
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.SimRuntimeDelete, Target: "--all"}, of, nil))
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.SimRuntimeDelete, Target: "../bad"}, of, nil))

	// Newest and booted runtimes refused.
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.SimRuntimeDelete, Target: uNewest}, of, nil))
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.SimRuntimeDelete, Target: uBooted}, of, nil))

	// Held mountPath or lsof error refused.
	held, _ := detect.ReadOpenFiles(context.Background(), systest.Host(home, &systest.Runner{Outputs: map[string]string{
		"lsof -n -P -w -u 501 -Fn": "p88\nn" + mountOld + "/lib.dylib\n",
	}}, now))
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.SimRuntimeDelete, Target: uOld}, held, nil))
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.SimRuntimeDelete, Target: uOld}, nil, detect.ErrNoOpenFiles))

	// No mount path to look up: refused when open files are unknown.
	r.Outputs["xcrun simctl runtime list -j"] = strings.Replace(runtimesJSON, mountOld, "", 1)
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.SimRuntimeDelete, Target: uOld}, nil, detect.ErrNoOpenFiles))

	// Fail closed when simctl list fails.
	delete(r.Outputs, "xcrun simctl runtime list -j")
	r.Errors = map[string]error{"xcrun simctl runtime list -j": errors.New("xcrun failed")}
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.SimRuntimeDelete, Target: uOld}, of, nil))

	// Valid superseded, unbooted, unheld runtime succeeds.
	r.Errors = nil
	r.Outputs["xcrun simctl runtime list -j"] = runtimesJSON
	if res := a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.SimRuntimeDelete, Target: uOld}, of, nil); !res.OK {
		t.Fatalf("sim runtime delete failed: %+v", res)
	}
	if r.Called("xcrun simctl runtime delete "+uOld) != 1 {
		t.Fatalf("expected 1 delete call, got %v", r.Calls)
	}
}

func TestRustupUninstallGuard(t *testing.T) {
	oldTC := "nightly-2025-07-25-aarch64-apple-darwin"
	ovTC := "nightly-2025-09-24-aarch64-apple-darwin"
	newTC := "nightly-2026-09-23-aarch64-apple-darwin"
	tcList := strings.Join([]string{
		"stable-aarch64-apple-darwin (active, default)",
		"nightly-aarch64-apple-darwin",
		oldTC,
		ovTC,
		newTC,
	}, "\n")
	ovList := "/Users/me/proj\t" + ovTC + "\n"

	r := &systest.Runner{Outputs: map[string]string{
		"rustup toolchain list":               tcList,
		"rustup override list":                ovList,
		"rustup toolchain uninstall " + oldTC: "info: uninstalled\n",
	}}
	a, home := newActor(t, r)
	of := emptyOpenFiles(t)
	tcDir := mkdir(t, filepath.Join(a.H.RustupDir(), "toolchains", oldTC))

	for _, bad := range []string{"stable-aarch64-apple-darwin", "nightly-aarch64-apple-darwin", ovTC, newTC, "../evil"} {
		mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.RustupUninstall, Target: bad}, of, nil))
	}

	// Held or lsof failure refused.
	held, _ := detect.ReadOpenFiles(context.Background(), systest.Host(home, &systest.Runner{Outputs: map[string]string{
		"lsof -n -P -w -u 501 -Fn": "p91\nn" + filepath.Join(tcDir, "f") + "\n",
	}}, now))
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.RustupUninstall, Target: oldTC}, held, nil))
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.RustupUninstall, Target: oldTC}, nil, detect.ErrNoOpenFiles))

	// Fail closed when override list fails.
	delete(r.Outputs, "rustup override list")
	r.Errors = map[string]error{"rustup override list": errors.New("rustup failed")}
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.RustupUninstall, Target: oldTC}, of, nil))

	// Valid superseded, unheld nightly succeeds.
	r.Errors = nil
	r.Outputs["rustup override list"] = ovList
	if res := a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.RustupUninstall, Target: oldTC}, of, nil); !res.OK {
		t.Fatalf("rustup uninstall failed: %+v", res)
	}
	if r.Called("rustup toolchain uninstall "+oldTC) != 1 {
		t.Fatalf("expected 1 uninstall call, got %v", r.Calls)
	}
}

func TestDeleteDepDirGuardsRealGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	a, home := newActor(t, &systest.Runner{Fallback: sys.Exec{}})
	root := filepath.Join(home, "GitHub")
	a.Roots = []string{root}
	// A month on, so every repo is idle and each refusal below has its own cause.
	later := func() time.Time { return time.Now().Add(30 * 24 * time.Hour) }
	a.H.Now = later
	of := emptyOpenFiles(t)
	refusedFor := func(r Result, why string) {
		t.Helper()
		mustRefuse(t, r)
		if !strings.Contains(r.Error, why) {
			t.Fatalf("refused for the wrong reason, want %q: %s", why, r.Error)
		}
	}

	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}

	repo := filepath.Join(root, "app")
	_ = os.MkdirAll(repo, 0o755)
	runGit(repo, "init", "-q", "-b", "main")
	_ = os.WriteFile(filepath.Join(repo, "package.json"), []byte("{}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "build.gradle"), []byte("// gradle\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "Podfile"), []byte("# pods\n"), 0o644)
	pods := mkdir(t, filepath.Join(repo, "Pods"))
	runGit(repo, "add", "package.json", "build.gradle", "Podfile", "Pods/f")
	runGit(repo, "commit", "-qm", "init")

	nm := mkdir(t, filepath.Join(repo, "node_modules"))
	gradleBuild := mkdir(t, filepath.Join(repo, "build"))

	// Unmarked build/ in another repo must be refused.
	repoNoGradle := filepath.Join(root, "nogradle")
	_ = os.MkdirAll(repoNoGradle, 0o755)
	runGit(repoNoGradle, "init", "-q", "-b", "main")
	unmarkedBuild := mkdir(t, filepath.Join(repoNoGradle, "build"))
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: unmarkedBuild}, of, nil))

	// Committed Pods/ must be refused.
	refusedFor(a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: pods}, of, nil), "tracked by git")
	if _, err := os.Stat(pods); err != nil {
		t.Fatal("tracked Pods was deleted")
	}

	// Bracketed Next.js-style path with git-tracked file must be treated literally and refused.
	bracketNM := mkdir(t, filepath.Join(repo, "apps", "[id]", "node_modules"))
	runGit(repo, "add", "apps/[id]/node_modules/f")
	runGit(repo, "commit", "-qm", "track bracketed dep")
	refusedFor(a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: bracketNM}, of, nil), "tracked by git")
	if _, err := os.Stat(bracketNM); err != nil {
		t.Fatal("tracked bracketed node_modules was deleted")
	}

	// Outside Roots and symlinked node_modules must be refused.
	outsideRepo := filepath.Join(home, "Other", "app")
	_ = os.MkdirAll(outsideRepo, 0o755)
	runGit(outsideRepo, "init", "-q", "-b", "main")
	_ = os.WriteFile(filepath.Join(outsideRepo, "package.json"), []byte("{}\n"), 0o644)
	outsideNM := mkdir(t, filepath.Join(outsideRepo, "node_modules"))
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: outsideNM}, of, nil))

	docs := mkdir(t, filepath.Join(home, "Documents"))
	subApp := filepath.Join(repo, "sub")
	_ = os.MkdirAll(subApp, 0o755)
	_ = os.WriteFile(filepath.Join(subApp, "package.json"), []byte("{}\n"), 0o644)
	symNM := filepath.Join(subApp, "node_modules")
	_ = os.Symlink(docs, symNM)
	mustRefuse(t, a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: symNM}, of, nil))

	// Fail closed if git ls-files errors.
	aFail, _ := newActor(t, &systest.Runner{Errors: map[string]error{"git -C " + repo + " -c core.fsmonitor=false ls-files -- :(literal)node_modules": errors.New("git failed")}})
	aFail.Roots = []string{root}
	aFail.H.Now = later
	refusedFor(aFail.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: nm}, of, nil), "git tracking")

	// Edited since the scan, or a server running from the repo: refused.
	a.H.Now = time.Now
	refusedFor(a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: nm}, of, nil), "repo used")
	a.H.Now = later
	server, _ := detect.ReadOpenFiles(context.Background(), systest.Host(home, &systest.Runner{Outputs: map[string]string{
		"lsof -n -P -w -u 501 -Fn": "p8\nn" + repo + "\n",
	}}, now))
	refusedFor(a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: nm}, server, nil), "in use")

	// Untracked node_modules and Gradle build succeed.
	if res := a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: nm}, of, nil); !res.OK {
		t.Fatalf("node_modules delete failed: %+v", res)
	}
	if res := a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: gradleBuild}, of, nil); !res.OK {
		t.Fatalf("gradle build delete failed: %+v", res)
	}
	if _, err := os.Stat(nm); !os.IsNotExist(err) {
		t.Fatal("node_modules still exists")
	}
	if _, err := os.Stat(gradleBuild); !os.IsNotExist(err) {
		t.Fatal("gradle build still exists")
	}
}

func TestDeleteClangModuleCacheGuard(t *testing.T) {
	psKey := "ps -Ao pid=,ppid=,uid=,etime=,rss=,args="
	r := &systest.Runner{Outputs: map[string]string{psKey: "7 1 501 00:01 1000 /usr/bin/clang -c a.m\n"}}
	a, home := newActor(t, r)
	a.H.UserTmpDir = filepath.Join(home, "T")
	of := emptyOpenFiles(t)
	cache := mkdir(t, filepath.Join(home, "C", "clang", "ModuleCache"))
	del := func(p string) Result {
		return a.Apply(context.Background(), finding.Finding{Status: finding.Cleanable, Action: finding.Delete, Target: p}, of, nil)
	}
	mustRefuse(t, del(cache)) // a compiler is running
	r.Outputs[psKey] = "7 1 501 00:01 1000 /usr/bin/zsh\n"
	mustRefuse(t, del(filepath.Dir(cache)))                         // the parent is not on the list
	mustRefuse(t, del(mkdir(t, filepath.Join(home, "C", "other")))) // nor is a neighbour
	if res := del(cache); !res.OK {
		t.Fatalf("clang module cache delete failed: %+v", res)
	}
	if _, err := os.Stat(cache); !os.IsNotExist(err) {
		t.Fatal("clang module cache still there")
	}
}

func TestTrashRefusedWhenUsedAgain(t *testing.T) {
	a, _ := newActor(t, &systest.Runner{})
	a.DryRun = true
	p := mkdir(t, filepath.Join(a.H.ClaudeTmp(), "s", "1"))
	f := finding.Finding{Status: finding.Cleanable, Action: finding.Trash, Target: p}
	mustRefuse(t, a.Apply(context.Background(), f, emptyOpenFiles(t), nil))
	ageTree(t, p)
	if r := a.Apply(context.Background(), f, emptyOpenFiles(t), nil); !r.OK {
		t.Fatalf("idle folder refused: %+v", r)
	}
}
