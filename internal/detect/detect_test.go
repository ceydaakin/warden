package detect

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ceydaakin/warden/internal/finding"
	"github.com/ceydaakin/warden/internal/sys"
	"github.com/ceydaakin/warden/internal/systest"
)

var now = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

func TestParseEtime(t *testing.T) {
	cases := map[string]time.Duration{
		"05:07":       5*time.Minute + 7*time.Second,
		"02:05:07":    2*time.Hour + 5*time.Minute + 7*time.Second,
		"07-15:47:07": 7*24*time.Hour + 15*time.Hour + 47*time.Minute + 7*time.Second,
	}
	for in, want := range cases {
		if got, ok := parseEtime(in); !ok || got != want {
			t.Errorf("parseEtime(%q) = %v, %v; want %v", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "12", "a:b", "1-2-3:4", "1:2:3:4"} {
		if _, ok := parseEtime(bad); ok {
			t.Errorf("parseEtime(%q) accepted bad input", bad)
		}
	}
}

func TestParseSwapAndLoad(t *testing.T) {
	total, used := parseSwap("total = 11264.00M  used = 9935.38M  free = 1328.62M  (encrypted)")
	if total != 11264 || used != 9935.38 {
		t.Fatalf("parseSwap = %v %v", total, used)
	}
	if l1, l5 := parseLoadAvg("{ 253.95 209.76 121.38 }"); l1 != 253.95 || l5 != 209.76 {
		t.Fatalf("parseLoadAvg = %v %v", l1, l5)
	}
	codes, w := healthWarnings(Health{Load1: 254, CPUs: 12, SwapUsedMB: 9935, SwapTotalMB: 11264, DiskFree: 39 << 30, DiskTotal: 460 << 30})
	if len(w) != 3 || strings.Join(codes, ",") != "load,swap,disk" {
		t.Fatalf("want load, swap and disk warnings, got %v %v", codes, w)
	}
	if _, w := healthWarnings(Health{Load1: 4, CPUs: 12, SwapUsedMB: 100, SwapTotalMB: 1024, DiskFree: 200 << 30, DiskTotal: 460 << 30}); len(w) != 0 {
		t.Fatalf("healthy machine got warnings %v", w)
	}
}

func TestProcessRules(t *testing.T) {
	ps := strings.Join([]string{
		"28639 1 501 06:20:40 23808 /opt/homebrew/bin/node /opt/homebrew/bin/firebase emulators:start --project demo",
		"100 1 501 00:30:00 1000 node node_modules/.bin/vite",                      // orphan but young
		"101 1 0 05:00:00 1000 node firebase emulators:start",                      // root's
		"102 1 501 05:00:00 1000 /usr/bin/python3 server.py",                       // not a dev tool
		"3161 3160 501 06-01:47:23 13000 node --require /x/tsx/dist/preflight.cjs", // attached, 6 days
		"104 103 501 10:00:00 1000 node expo start",                                // attached, 10h
		"garbage line",
	}, "\n")
	fs := processFindings(parsePS([]byte(ps)), 501)
	if len(fs) != 2 {
		t.Fatalf("want 2 findings, got %d: %+v", len(fs), fs)
	}
	if fs[0].PID != 28639 || fs[0].Status != finding.Cleanable || fs[0].Action != finding.Kill {
		t.Errorf("orphan emulator: %+v", fs[0])
	}
	if fs[1].PID != 3161 || !strings.Contains(fs[1].Reason, "6 days") {
		t.Errorf("long tsx: %+v", fs[1])
	}
}

func TestLiveClientsMarksServedOrphanInUse(t *testing.T) {
	r := &systest.Runner{Outputs: map[string]string{
		"lsof -a -n -P -p 10,11 -i TCP -s TCP:LISTEN -Fn":    "p10\nf14\nn127.0.0.1:8080\np11\nn[::1]:4400\n",
		"lsof -n -P -i TCP:8080,4400 -s TCP:ESTABLISHED -Fp": "p11\np88199\np10\n",
	}}
	h := systest.Host(t.TempDir(), r, now)
	procs := []proc{{PID: 10, PPID: 1, UID: 501, RSSKB: 100, Args: "firebase emulators:start"}, {PID: 11, PPID: 10, UID: 501, RSSKB: 900}}
	fs := []finding.Finding{{Kind: finding.Process, PID: 10, Status: finding.Cleanable}}
	enrichProcesses(context.Background(), h, procs, fs)
	if fs[0].Status != finding.InUse || !strings.Contains(fs[0].Reason, "88199") {
		t.Fatalf("served orphan must be in use: %+v", fs[0])
	}
	if fs[0].Bytes != 1000*1024 {
		t.Fatalf("tree RAM = %d, want child RAM included", fs[0].Bytes)
	}

	// Only connections inside its own tree: still cleanable.
	r.Outputs["lsof -n -P -i TCP:8080,4400 -s TCP:ESTABLISHED -Fp"] = "p11\np10\n"
	fs = []finding.Finding{{Kind: finding.Process, PID: 10, Status: finding.Cleanable}}
	enrichProcesses(context.Background(), h, procs, fs)
	if fs[0].Status != finding.Cleanable {
		t.Fatalf("internal connections only must stay cleanable: %+v", fs[0])
	}
}

func TestContainerRules(t *testing.T) {
	out := `{"ID":"a","Names":"app-mongo-test","Image":"mongo:8","CreatedAt":"2026-12-02 10:00:00 +0300 +03"}
{"ID":"b","Names":"app-mongo","Image":"mongo:8","CreatedAt":"2026-12-01 10:00:00 +0300 +03"}
{"ID":"c","Names":"e2e-db","Image":"postgres","CreatedAt":"2026-12-05 11:00:00 +0000 UTC"}
not json`
	fs := containerFindings([]byte(out), now)
	if len(fs) != 1 || fs[0].Target != "app-mongo-test" || fs[0].Action != finding.DockerStop {
		t.Fatalf("want only the old test container, got %+v", fs)
	}
}

func TestOpenFilesHolds(t *testing.T) {
	of := parseLsof([]byte("p1\nfcwd\nn/a/b-c\np2\nn/a/b/x/file\np3\nn/private/tmp/claude-501/s/9/out.log\nnpipe\n"))
	cases := []struct {
		path string
		want bool
		pid  int
	}{
		{"/a/b", true, 2},   // child held; "/a/b-c" sorts in between
		{"/a/b-c", true, 1}, // exact
		{"/a/bc", false, 0},
		{"/a", true, 1},
		{"/tmp/claude-501/s/9", true, 3}, // /tmp is /private/tmp
		{"/z", false, 0},
	}
	for _, c := range cases {
		if got, pid := of.Holds(c.path); got != c.want || pid != c.pid {
			t.Errorf("Holds(%q) = %v,%d; want %v,%d", c.path, got, pid, c.want, c.pid)
		}
	}
}

func TestReadOpenFilesFailsClosed(t *testing.T) {
	r := &systest.Runner{Outputs: map[string]string{"lsof -n -P -w -u 501 -Fn": ""}}
	if _, err := ReadOpenFiles(context.Background(), systest.Host(t.TempDir(), r, now)); err == nil {
		t.Fatal("empty lsof output must be an error, not 'nothing in use'")
	}
	if held, _ := holds(nil, ErrNoOpenFiles, "/anything"); !held {
		t.Fatal("unknown open files must count as held")
	}
}

func TestClassifyWorktree(t *testing.T) {
	old := now.Add(-30 * 24 * time.Hour)
	cases := []struct {
		name   string
		w      worktreeInfo
		status finding.Status
		reason string
	}{
		{"unpushed", worktreeInfo{Unpushed: 2, LastCommit: old}, finding.Keep, "2 commits not pushed"},
		{"no upstream, not on remote", worktreeInfo{Unpushed: -1, LastCommit: old}, finding.Keep, "not on the remote"},
		{"recent", worktreeInfo{LastCommit: now.Add(-5 * time.Hour)}, finding.Keep, "5h ago"},
		{"open PR active", worktreeInfo{PRState: "OPEN", LastCommit: now.Add(-5 * 24 * time.Hour)}, finding.Keep, "open PR"},
		{"open PR stale", worktreeInfo{PRState: "OPEN", LastCommit: old}, finding.Cleanable, "idle 30 days"},
		{"merged dirty", worktreeInfo{PRState: "MERGED", Dirty: 2, Untracked: 1, LastCommit: old}, finding.Cleanable, "3 uncommitted files will be backed up"},
		{"detached on remote", worktreeInfo{Branch: "HEAD", Unpushed: -1, OnRemote: true, LastCommit: old}, finding.Cleanable, "detached"},
	}
	for _, c := range cases {
		f := classifyWorktree(c.w, now)
		if f.Status != c.status || !strings.Contains(f.Reason, c.reason) {
			t.Errorf("%s: got %s %q", c.name, f.Status, f.Reason)
		}
	}
}

func TestGithubRepo(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/acme/api-server.git": "acme/api-server",
		"git@github.com:ceydaakin/warden.git":    "ceydaakin/warden",
		"https://gitlab.com/a/b.git":             "",
		"https://github.com/a":                   "",
	} {
		if got := githubRepo(in); got != want {
			t.Errorf("githubRepo(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestScratchRules(t *testing.T) {
	home := t.TempDir()
	h := systest.Host(home, &systest.Runner{}, now)
	mk := func(rel string, size int, age time.Duration) string {
		p := filepath.Join(h.ClaudeTmp(), rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, make([]byte, size), 0o644); err != nil {
			t.Fatal(err)
		}
		ts := now.Add(-age)
		for q := p; q != h.ClaudeTmp(); q = filepath.Dir(q) {
			_ = os.Chtimes(q, ts, ts)
		}
		return p
	}
	mk("s/111/scratchpad/derived/big.bin", 60<<20, 30*time.Hour) // idle, big
	mk("s/222/scratchpad/out.bin", 60<<20, time.Hour)            // recent
	mk("s/333/scratchpad/small.bin", 1<<20, 30*time.Hour)        // too small
	held := mk("s/444/scratchpad/run.log", 60<<20, 30*time.Hour) // idle but open
	of := parseLsof([]byte("p9\nn" + held + "\n"))

	got := map[string]finding.Finding{}
	for _, f := range scratchFindings(h, of, nil) {
		got[filepath.Base(f.Target)] = f
	}
	if f := got["111"]; f.Status != finding.Cleanable || f.Action != finding.Trash || !strings.Contains(f.Reason, "derived") {
		t.Errorf("idle scratch: %+v", f)
	}
	if got["222"].Status != finding.Keep {
		t.Errorf("recent scratch must be kept: %+v", got["222"])
	}
	if _, ok := got["333"]; ok {
		t.Errorf("small scratch must not be listed")
	}
	if got["444"].Status != finding.InUse {
		t.Errorf("open scratch must be in use: %+v", got["444"])
	}
	for _, f := range scratchFindings(h, nil, ErrNoOpenFiles) {
		if f.Status == finding.Cleanable {
			t.Errorf("without lsof nothing may be cleanable: %+v", f)
		}
	}
}

// Each cache added on 2026-12-11 (missed by the first real cleanup) is found.
func TestCacheFindingsNewCaches(t *testing.T) {
	home := t.TempDir()
	h := systest.Host(home, &systest.Runner{}, now)
	h.DirSize = func(string) int64 { return 200 << 20 }
	t.Setenv("UV_LINK_MODE", "")
	want := []string{"miniconda3/pkgs", "anaconda3/pkgs", "miniforge3/pkgs", "go/pkg/mod", ".cache/uv", "Library/Developer/Xcode/iOS DeviceSupport"}
	for _, rel := range want {
		if err := os.MkdirAll(filepath.Join(home, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	got := map[string]bool{}
	for _, f := range cacheFindings(h, &OpenFiles{}, nil) {
		got[f.Target] = f.Status == finding.Cleanable && f.Action == finding.Delete
		if f.Title == "iOS DeviceSupport" && !strings.Contains(f.Reason, "iPhone is next connected") {
			t.Errorf("DeviceSupport reason = %q", f.Reason)
		}
	}
	for _, rel := range want {
		if !got[filepath.Join(home, rel)] {
			t.Errorf("%s not offered as a cleanable cache (got %v)", rel, got)
		}
	}
}

// A cache that environments symlink into is kept, never offered: conda
// softlinked records, or uv in symlink mode (env var or uv.toml).
func TestLinkedCachesAreKept(t *testing.T) {
	status := func(t *testing.T, home, rel string) finding.Status {
		t.Helper()
		h := systest.Host(home, &systest.Runner{}, now)
		h.DirSize = func(string) int64 { return 200 << 20 }
		for _, f := range cacheFindings(h, &OpenFiles{}, nil) {
			if f.Target == filepath.Join(home, rel) {
				return f.Status
			}
		}
		t.Fatalf("%s not found", rel)
		return ""
	}
	write := func(t *testing.T, p, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	home := t.TempDir()
	_ = os.MkdirAll(filepath.Join(home, "miniconda3", "pkgs"), 0o755)
	write(t, filepath.Join(home, "miniconda3", "envs", "a", "conda-meta", "zlib.json"), `{"link":{"source":"x","type":1}}`)
	if got := status(t, home, "miniconda3/pkgs"); got != finding.Cleanable {
		t.Fatalf("hard-linked conda: %s, want cleanable", got)
	}
	write(t, filepath.Join(home, "miniconda3", "envs", "b", "conda-meta", "numpy.json"), `{"link":{"source":"x","type":2}}`)
	if got := status(t, home, "miniconda3/pkgs"); got != finding.Keep {
		t.Fatalf("softlinked conda: %s, want keep", got)
	}

	// An env made with --prefix outside miniconda3, listed by conda.
	home = t.TempDir()
	_ = os.MkdirAll(filepath.Join(home, "miniconda3", "pkgs"), 0o755)
	elsewhere := filepath.Join(home, "proj", "env")
	write(t, filepath.Join(elsewhere, "conda-meta", "zlib.json"), `{"link":{"source":"x","type":2}}`)
	if got := status(t, home, "miniconda3/pkgs"); got != finding.Cleanable {
		t.Fatalf("unlisted prefix env: %s, want cleanable", got)
	}
	write(t, filepath.Join(home, ".conda", "environments.txt"), home+"/miniconda3\n"+elsewhere+"\n")
	if got := status(t, home, "miniconda3/pkgs"); got != finding.Keep {
		t.Fatalf("softlinked --prefix env: %s, want keep", got)
	}

	home = t.TempDir()
	old := uvSystemConfig
	uvSystemConfig = filepath.Join(home, "no-such-uv.toml")
	defer func() { uvSystemConfig = old }()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "cfg"))
	_ = os.MkdirAll(filepath.Join(home, ".cache", "uv"), 0o755)
	t.Setenv("UV_LINK_MODE", "symlink")
	if got := status(t, home, ".cache/uv"); got != finding.Keep {
		t.Fatalf("UV_LINK_MODE=symlink: %s, want keep", got)
	}
	os.Unsetenv("UV_LINK_MODE")
	write(t, filepath.Join(home, "cfg", "uv", "uv.toml"), "# uv\nlink-mode = \"symlink\"  # shared\n[pip]\n")
	if got := status(t, home, ".cache/uv"); got != finding.Keep {
		t.Fatalf("uv.toml symlink: %s, want keep", got)
	}
	write(t, filepath.Join(home, "cfg", "uv", "uv.toml"), "[pip]\nlink-mode = \"symlink\"\n")
	if got := status(t, home, ".cache/uv"); got != finding.Cleanable {
		t.Fatalf("link-mode under [pip] is not top-level: %s, want cleanable", got)
	}
}

func TestKeepOpenPath(t *testing.T) {
	if keepOpenPath("/usr/lib/libSystem.B.dylib") {
		t.Fatal("system path kept")
	}
	if keepOpenPath("/Applications/Safari.app/Contents/MacOS/Safari") {
		t.Fatal("app path kept")
	}
	if keepOpenPath("/System/Library/Frameworks/x") {
		t.Fatal("System path kept")
	}
	if !keepOpenPath("/Users/me/Library/Caches/go-build/x") {
		t.Fatal("home cache dropped")
	}
	if !keepOpenPath("/private/tmp/git2-followup/x") {
		t.Fatal("tmp worktree dropped")
	}
	if !keepOpenPath("/opt/src/app-feat/main.go") {
		t.Fatal("worktree under /opt dropped")
	}
	if !keepOpenPath("/usr/local/src/wt/main.go") {
		t.Fatal("worktree under /usr/local dropped")
	}
	if !keepOpenPath("/a/b") {
		t.Fatal("test path dropped")
	}
}

func TestParseLsofDropsSystemPaths(t *testing.T) {
	of := parseLsof([]byte("p1\nn/usr/lib/x\np2\nn/Users/me/.npm/_npx/a\n"))
	if got, _ := of.Holds("/usr/lib"); got {
		t.Fatal("kept /usr/lib")
	}
	if got, pid := of.Holds("/Users/me/.npm/_npx"); !got || pid != 2 {
		t.Fatalf("Holds npm = %v %d", got, pid)
	}
}

func TestParseLsofPathCap(t *testing.T) {
	old := maxOpenPaths
	maxOpenPaths = 1
	defer func() { maxOpenPaths = old }()
	of := parseLsof([]byte("p1\nn/a/one\np2\nn/a/two\n"))
	if got, pid := of.Holds("/a/one"); !got || pid != 1 {
		t.Fatalf("first path = %v %d", got, pid)
	}
	if got, _ := of.Holds("/a/two"); got {
		t.Fatal("second path kept past the cap")
	}
}

// Linked worktrees one folder deeper than the root were invisible, and Claude
// scratch worktrees are owned by the scratch detector.
func TestWorktreeDirsNested(t *testing.T) {
	home := t.TempDir()
	h := systest.Host(home, &systest.Runner{}, now)
	root := filepath.Join(home, "GitHub")
	nested := filepath.Join(root, "org", "feat")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, ".git"), []byte("gitdir: ../app/.git/worktrees/feat\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	scratch := filepath.Join(h.ClaudeTmp(), "s", "1", "wt")
	if err := os.MkdirAll(scratch, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scratch, ".git"), []byte("gitdir: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := worktreeDirs(context.Background(), h, []string{root})
	if len(got) != 1 || got[0] != nested {
		t.Fatalf("worktreeDirs = %v, want only nested %s", got, nested)
	}
}

// A submodule also has a .git file; walking one extra folder must not treat it
// as a linked worktree (review 2026-12-19).
func TestWorktreeDirsSkipsSubmodule(t *testing.T) {
	home := t.TempDir()
	h := systest.Host(home, &systest.Runner{}, now)
	root := filepath.Join(home, "GitHub")
	lib := filepath.Join(root, "org", "lib")
	if err := os.MkdirAll(lib, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lib, ".git"), []byte("gitdir: ../../app/.git/modules/lib\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := worktreeDirs(context.Background(), h, []string{root})
	if len(got) != 0 {
		t.Fatalf("worktreeDirs = %v, want no submodule", got)
	}
}

func TestWorktreeDirsUsesGitList(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	home := t.TempDir()
	root := filepath.Join(home, "GitHub")
	main := filepath.Join(root, "app")
	outside := filepath.Join(home, "tmp-wt")
	h := systest.Host(home, &systest.Runner{Fallback: sys.Exec{}}, now)
	run := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	if err := os.MkdirAll(main, 0o755); err != nil {
		t.Fatal(err)
	}
	run(main, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(main, "a.txt"), []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(main, "add", ".")
	run(main, "commit", "-qm", "init")
	run(main, "worktree", "add", "-q", "-b", "feat/out", outside)
	scratch := filepath.Join(h.ClaudeTmp(), "wt")
	if err := os.MkdirAll(h.ClaudeTmp(), 0o755); err != nil {
		t.Fatal(err)
	}
	run(main, "worktree", "add", "-q", "-b", "feat/scratch", scratch)
	got := worktreeDirs(context.Background(), h, []string{root})
	for _, p := range got {
		gp, err := filepath.EvalSymlinks(p)
		if err != nil {
			gp = p
		}
		sp, err := filepath.EvalSymlinks(scratch)
		if err != nil {
			sp = filepath.Clean(scratch)
		}
		if gp == sp {
			t.Fatalf("Claude tmp worktree was offered: %s", p)
		}
	}
	want, err := filepath.EvalSymlinks(outside)
	if err != nil {
		want = filepath.Clean(outside)
	}
	found := false
	for _, p := range got {
		gp, err := filepath.EvalSymlinks(p)
		if err != nil {
			gp = p
		}
		if gp == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("worktreeDirs = %v, want outside %s", got, want)
	}
}

// Caches added 2026-12-19 after a scan on this machine missed ~9 GB.
func TestCacheFindingsMissedCaches(t *testing.T) {
	home := t.TempDir()
	h := systest.Host(home, &systest.Runner{}, now)
	h.DirSize = func(string) int64 { return 200 << 20 }
	t.Setenv("UV_LINK_MODE", "")
	want := []string{
		".npm/_npx", ".gradle/wrapper", ".m2/repository", ".pub-cache",
		"Library/Caches/ms-playwright", ".cache/huggingface/hub", ".cache/huggingface/datasets",
		".cocoapods/repos", ".cache/pip", ".cache/firebase",
	}
	for _, rel := range want {
		if err := os.MkdirAll(filepath.Join(home, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	got := map[string]bool{}
	for _, f := range cacheFindings(h, &OpenFiles{}, nil) {
		got[f.Target] = f.Status == finding.Cleanable && f.Action == finding.Delete
	}
	for _, rel := range want {
		if !got[filepath.Join(home, rel)] {
			t.Errorf("%s not offered as a cleanable cache (got %v)", rel, got)
		}
	}
}
