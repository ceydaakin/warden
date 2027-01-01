package detect

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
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

func TestOpenFilesVarAliasesAndSimMounts(t *testing.T) {
	lsof := strings.Join([]string{
		"p10",
		"n/private/var/folders/9h/abc/T/cursor-sandbox-cache/lock",
		"p11",
		"n/private/var/tmp/_bazel_ceyda/server.pid",
		"p12",
		"n/private/var/run/com.apple.security.cryptexd/mnt/com.apple.iPhoneOS.SimulatorRuntime-v24.2/lib.dylib",
		"p13",
		"n/Library/Developer/CoreSimulator/Volumes/iOS_24B/RuntimeRoot/bin",
		"p14",
		"n/private/var/run/syslog",
		"p15",
		"n/Library/Preferences/com.apple.finder.plist",
	}, "\n")
	of := parseLsof([]byte(lsof))
	if held, pid := of.Holds("/var/folders/9h/abc/T/cursor-sandbox-cache"); !held || pid != 10 {
		t.Fatalf("/var alias failed: held=%v pid=%d", held, pid)
	}
	if held, pid := of.Holds("/var/tmp/_bazel_ceyda"); !held || pid != 11 {
		t.Fatalf("/var/tmp alias failed: held=%v pid=%d", held, pid)
	}
	if held, pid := of.Holds("/private/var/run/com.apple.security.cryptexd/mnt/com.apple.iPhoneOS.SimulatorRuntime-v24.2"); !held || pid != 12 {
		t.Fatalf("cryptex simulator mount not tracked: held=%v pid=%d", held, pid)
	}
	if held, pid := of.Holds("/Library/Developer/CoreSimulator/Volumes/iOS_24B"); !held || pid != 13 {
		t.Fatalf("CoreSimulator volume mount not tracked: held=%v pid=%d", held, pid)
	}
	if held, _ := of.Holds("/private/var/run/syslog"); held {
		t.Fatal("ordinary /private/var/run path should still be dropped")
	}
	if held, _ := of.Holds("/Library/Preferences"); held {
		t.Fatal("ordinary /Library path should still be dropped")
	}
}

func TestCacheFindings20261221(t *testing.T) {
	home := t.TempDir()
	h := systest.Host(home, &systest.Runner{}, now)
	h.DirSize = func(string) int64 { return 200 << 20 }
	want := []string{
		"Library/Application Support/Code/CachedExtensionVSIXs",
		"Library/Caches/Google/Chrome",
		"Library/Caches/dotslash",
		"Library/Application Support/Claude/Cache.noindex",
		"Library/Application Support/Cursor/CachedData",
		".cache/node",
		".cache/mongodb-binaries",
		".cache/chrome-devtools-mcp",
		"Library/Caches/electron",
		"Library/Caches/node-gyp",
		"Library/Caches/loom-updater",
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
			t.Errorf("%s not offered as a cleanable cache", rel)
		}
	}
}

func TestTempCacheFindings(t *testing.T) {
	home := t.TempDir()
	h := systest.Host(home, &systest.Runner{}, now)
	sizes := map[string]int64{}
	h.DirSize = func(p string) int64 { return sizes[p] }

	mkDir := func(p string, sz int64, age time.Duration) string {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		f := filepath.Join(p, "data")
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		ts := now.Add(-age)
		_ = os.Chtimes(f, ts, ts)
		_ = os.Chtimes(p, ts, ts)
		sizes[p] = sz
		return p
	}

	bazel := mkDir(filepath.Join(h.VarTmp(), "_bazel_testuser"), 200<<20, 24*time.Hour)
	cursor := mkDir(filepath.Join(h.UserTmp(), "cursor-sandbox-cache"), 200<<20, 24*time.Hour)
	goOld := mkDir(filepath.Join(h.UserTmp(), "go-build111"), 200<<20, 20*time.Hour)
	goNew := mkDir(filepath.Join(h.UserTmp(), "go-build222"), 200<<20, 2*time.Hour)
	_ = mkDir(filepath.Join(h.UserTmp(), "go-build333"), 10<<20, 20*time.Hour)
	// Symlinked go-build dir must be ignored.
	outside := mkDir(filepath.Join(home, "outside"), 200<<20, 24*time.Hour)
	if err := os.Symlink(outside, filepath.Join(h.UserTmp(), "go-build444")); err != nil {
		t.Fatal(err)
	}
	sizes[filepath.Join(h.UserTmp(), "go-build444")] = 200 << 20

	byTarget := func(fs []finding.Finding) map[string]finding.Finding {
		m := map[string]finding.Finding{}
		for _, f := range fs {
			m[f.Target] = f
		}
		return m
	}

	// macOS CursorUIViewService must NOT mark Cursor sandbox in use.
	uiOnly := []proc{{PID: 99, UID: 501, Args: "/System/Library/PrivateFrameworks/TextInputUIMacHelper.framework/CursorUIViewService"}}
	m := byTarget(tempCacheFindings(h, uiOnly, &OpenFiles{}, nil))
	if f := m[bazel]; f.Status != finding.Cleanable || f.Action != finding.Delete {
		t.Errorf("bazel cleanable: %+v", f)
	}
	if f := m[cursor]; f.Status != finding.Cleanable || f.Action != finding.Delete {
		t.Errorf("cursor cleanable: %+v", f)
	}
	if f := m[goOld]; f.Status != finding.Cleanable || f.Action != finding.Delete {
		t.Errorf("goOld cleanable: %+v", f)
	}
	if f := m[goNew]; f.Status != finding.Keep {
		t.Errorf("goNew must be Keep, got %+v", f)
	}
	if _, ok := m[filepath.Join(h.UserTmp(), "go-build333")]; ok {
		t.Error("small go-build dir must not be listed")
	}
	if _, ok := m[filepath.Join(h.UserTmp(), "go-build444")]; ok {
		t.Error("symlinked go-build dir must not be listed")
	}

	// A process holding a file in any of them marks it InUse.
	heldAll := parseLsof([]byte("p5\nn" + bazel + "/data\nn" + cursor + "/data\nn" + goOld + "/data\n"))
	mh := byTarget(tempCacheFindings(h, nil, heldAll, nil))
	for _, p := range []string{bazel, cursor, goOld} {
		if mh[p].Status != finding.InUse {
			t.Errorf("held %s must be InUse: %+v", p, mh[p])
		}
	}

	// Running bazel and Cursor.app mark them InUse.
	running := []proc{
		{PID: 201, UID: 501, Args: "bazel(myrepo) -Xmx4g"},
		{PID: 202, UID: 501, Args: "/Applications/Cursor.app/Contents/MacOS/Cursor"},
	}
	m2 := byTarget(tempCacheFindings(h, running, &OpenFiles{}, nil))
	if m2[bazel].Status != finding.InUse {
		t.Errorf("running bazel must mark InUse: %+v", m2[bazel])
	}
	if m2[cursor].Status != finding.InUse {
		t.Errorf("running Cursor.app must mark InUse: %+v", m2[cursor])
	}

	// Unsafe username must produce no Bazel finding.
	hBad := *h
	hBad.User = "../etc"
	if p := BazelCachePath(&hBad); p != "" {
		t.Fatalf("unsafe username produced path %q", p)
	}
}

func TestParseDockerSize(t *testing.T) {
	cases := map[string]int64{
		"0B":            0,
		"0B (0%)":       0,
		"10.39GB (55%)": 10_390_000_000,
		"950MB (100%)":  950_000_000,
		"1.2kB":         1200,
		"2.5GiB (10%)":  2_684_354_560,
		"bad":           0,
		"":              0,
	}
	for in, want := range cases {
		if got := parseDockerSize(in); got != want {
			t.Errorf("parseDockerSize(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestDockerPruneFindings(t *testing.T) {
	dfKey := "docker system df --format {{json .}}"
	r := &systest.Runner{Outputs: map[string]string{
		dfKey: strings.Join([]string{
			`{"Type":"Images","Size":"18.68GB","Reclaimable":"10.39GB (55%)"}`,
			`{"Type":"Containers","Size":"9.2MB","Reclaimable":"4.3MB (46%)"}`,
			`{"Type":"Local Volumes","Size":"6.9GB","Reclaimable":"1.89GB (27%)"}`,
			`{"Type":"Build Cache","Size":"2.245GB","Reclaimable":"0B"}`,
		}, "\n"),
	}}
	h := systest.Host(t.TempDir(), r, now)
	h.Has = func(name string) bool { return name == "docker" }

	// A remote or unknown endpoint: nothing is offered.
	epKey := "docker context inspect --format {{.Endpoints.docker.Host}}"
	if fs := dockerPruneFindings(context.Background(), h); len(fs) != 0 {
		t.Fatalf("unknown docker endpoint must offer nothing, got %+v", fs)
	}
	r.Outputs[epKey] = "ssh://build-server\n"
	if fs := dockerPruneFindings(context.Background(), h); len(fs) != 0 {
		t.Fatalf("remote docker must offer nothing, got %+v", fs)
	}
	r.Outputs[epKey] = "unix:///var/run/docker.sock\n"

	fs := dockerPruneFindings(context.Background(), h)
	if len(fs) != 1 || fs[0].Target != "docker:images" || fs[0].Action != finding.DockerImagePrune || fs[0].Status != finding.Cleanable {
		t.Fatalf("want only unused images, got %+v", fs)
	}
	if fs[0].Bytes != 10_390_000_000 {
		t.Fatalf("bytes = %d, want 10390000000", fs[0].Bytes)
	}

	// Now with reclaimable Build Cache >= 100 MB.
	r.Outputs[dfKey] = `{"Type":"Build Cache","Size":"2.5GB","Reclaimable":"1.5GB (60%)"}` + "\n"
	fs2 := dockerPruneFindings(context.Background(), h)
	if len(fs2) != 1 || fs2[0].Target != "docker:build-cache" || fs2[0].Action != finding.DockerBuilderPrune || fs2[0].Bytes != 1_500_000_000 {
		t.Fatalf("want build cache finding, got %+v", fs2)
	}
}

func TestSimulatorRuntimeFindings(t *testing.T) {
	uNewest := "11111111-1111-1111-1111-111111111111"
	uBooted := "22222222-2222-2222-2222-222222222222"
	uOld := "33333333-3333-3333-3333-333333333333"
	uWatch := "44444444-4444-4444-4444-444444444444"
	mountOld := "/private/var/run/com.apple.security.cryptexd/mnt/com.apple.iPhoneOS.SimulatorRuntime-v24.2"

	runtimesJSON := `{
		"` + uNewest + `": {"identifier":"` + uNewest + `","platformIdentifier":"com.apple.platform.iphonesimulator","runtimeIdentifier":"com.apple.CoreSimulator.SimRuntime.iOS-27-10","version":"27.10","build":"24D10","mountPath":"/private/var/run/com.apple.security.cryptexd/mnt/v27.10","sizeBytes":9000000000,"state":"Ready","deletable":true},
		"` + uBooted + `": {"identifier":"` + uBooted + `","platformIdentifier":"com.apple.platform.iphonesimulator","runtimeIdentifier":"com.apple.CoreSimulator.SimRuntime.iOS-27-3","version":"27.3","build":"24C64","mountPath":"/private/var/run/com.apple.security.cryptexd/mnt/v27.3","sizeBytes":8900000000,"state":"Ready","deletable":true},
		"` + uOld + `":    {"identifier":"` + uOld + `","platformIdentifier":"com.apple.platform.iphonesimulator","runtimeIdentifier":"com.apple.CoreSimulator.SimRuntime.iOS-27-2","version":"27.2","build":"24B8117","mountPath":"` + mountOld + `","sizeBytes":8200000000,"state":"Ready","deletable":true},
		"` + uWatch + `":  {"identifier":"` + uWatch + `","platformIdentifier":"com.apple.platform.watchsimulator","runtimeIdentifier":"com.apple.CoreSimulator.SimRuntime.watchOS-12-0","version":"12.0","build":"23R1","mountPath":"","sizeBytes":4000000000,"state":"Ready","deletable":true}
	}`
	bootedJSON := `{"devices":{"com.apple.CoreSimulator.SimRuntime.iOS-27-3":[{"udid":"dev-1","state":"Booted"}]}}`

	r := &systest.Runner{Outputs: map[string]string{
		"xcrun simctl runtime list -j":        runtimesJSON,
		"xcrun simctl list devices booted -j": bootedJSON,
	}}
	h := systest.Host(t.TempDir(), r, now)
	h.Has = func(name string) bool { return name == "xcrun" }

	got := map[string]finding.Finding{}
	for _, f := range simulatorFindings(context.Background(), h, &OpenFiles{}, nil) {
		got[f.Target] = f
	}
	if _, ok := got[uNewest]; ok {
		t.Error("newest iOS 27.10 runtime must never be offered")
	}
	if _, ok := got[uWatch]; ok {
		t.Error("sole watchOS runtime must never be offered")
	}
	if f := got[uBooted]; f.Status != finding.InUse {
		t.Errorf("booted iOS 27.3 must be InUse, got %+v", f)
	}
	if f := got[uOld]; f.Status != finding.Cleanable || f.Action != finding.SimRuntimeDelete || f.Bytes != 8200000000 || !strings.Contains(f.Reason, "superseded by 27.10") {
		t.Errorf("old iOS 27.2 cleanable: %+v", f)
	}

	// Held mountPath or lsof error marks uOld InUse.
	heldOF := parseLsof([]byte("p55\nn" + mountOld + "/lib.dylib\n"))
	for _, f := range simulatorFindings(context.Background(), h, heldOF, nil) {
		if f.Target == uOld && f.Status != finding.InUse {
			t.Errorf("held mountPath must be InUse: %+v", f)
		}
	}
	for _, f := range simulatorFindings(context.Background(), h, nil, ErrNoOpenFiles) {
		if f.Target == uOld && f.Status != finding.InUse {
			t.Errorf("lsof failure must mark InUse: %+v", f)
		}
	}
}

func TestRustupNightlyFindings(t *testing.T) {
	home := t.TempDir()
	tcList := strings.Join([]string{
		"stable-aarch64-apple-darwin (active, default)",
		"beta-aarch64-apple-darwin",
		"nightly-aarch64-apple-darwin",
		"nightly-2025-07-25-aarch64-apple-darwin",
		"nightly-2025-09-24-aarch64-apple-darwin",
		"nightly-2026-09-23-aarch64-apple-darwin",
		"nightly-2025-01-01-x86_64-apple-darwin",
	}, "\n")
	ovList := "/Users/me/proj\tnightly-2025-09-24-aarch64-apple-darwin\n"
	r := &systest.Runner{Outputs: map[string]string{
		"rustup toolchain list": tcList,
		"rustup override list":  ovList,
	}}
	h := systest.Host(home, r, now)
	h.Has = func(name string) bool { return name == "rustup" }
	h.DirSize = func(string) int64 { return 1200 << 20 }

	oldTC := "nightly-2025-07-25-aarch64-apple-darwin"
	tcDir := filepath.Join(h.RustupDir(), "toolchains", oldTC)
	if err := os.MkdirAll(tcDir, 0o755); err != nil {
		t.Fatal(err)
	}

	fs := rustupFindings(context.Background(), h, &OpenFiles{}, nil)
	if len(fs) != 1 || fs[0].Target != oldTC || fs[0].Action != finding.RustupUninstall || fs[0].Status != finding.Cleanable {
		t.Fatalf("want only oldTC cleanable, got %+v", fs)
	}
	if !strings.Contains(fs[0].Reason, "nightly-2026-09-23-aarch64-apple-darwin") {
		t.Errorf("reason = %q, want newest nightly named", fs[0].Reason)
	}

	// Held toolchain dir or lsof failure marks InUse.
	heldOF := parseLsof([]byte("p70\nn" + filepath.Join(tcDir, "bin", "rustc") + "\n"))
	fsHeld := rustupFindings(context.Background(), h, heldOF, nil)
	if len(fsHeld) != 1 || fsHeld[0].Status != finding.InUse {
		t.Fatalf("held toolchain must be InUse, got %+v", fsHeld)
	}
	fsNoLsof := rustupFindings(context.Background(), h, nil, ErrNoOpenFiles)
	if len(fsNoLsof) != 1 || fsNoLsof[0].Status != finding.InUse {
		t.Fatalf("lsof failure must mark InUse, got %+v", fsNoLsof)
	}
}

func TestDepFindings(t *testing.T) {
	home, _ := filepath.EvalSymlinks(t.TempDir())
	root := filepath.Join(home, "GitHub")
	oldTS := now.Add(-14 * 24 * time.Hour)
	recentTS := now.Add(-24 * time.Hour)

	touchTree := func(dir string, ts time.Time) {
		_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err == nil {
				_ = os.Chtimes(p, ts, ts)
			}
			return nil
		})
	}
	mkFile := func(p string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mkRepo := func(name string) string {
		dir := filepath.Join(root, name)
		mkFile(filepath.Join(dir, ".git", "HEAD"))
		return dir
	}

	// 1. Idle monorepo with root package.json + root & nested node_modules.
	mono := mkRepo("mono")
	mkFile(filepath.Join(mono, "package.json"))
	mkFile(filepath.Join(mono, "node_modules", "a.js"))
	mkFile(filepath.Join(mono, "apps", "web", "node_modules", "b.js"))
	touchTree(mono, oldTS)

	// 2. Gradle build vs unmarked build.
	gradle := mkRepo("gradle-app")
	mkFile(filepath.Join(gradle, "build.gradle.kts"))
	mkFile(filepath.Join(gradle, "build", "out.jar"))
	touchTree(gradle, oldTS)

	plainBuild := mkRepo("plain-build")
	mkFile(filepath.Join(plainBuild, "build", "script.sh"))
	touchTree(plainBuild, oldTS)

	// 3. Python .venv with pyvenv.cfg vs without.
	pyGood := mkRepo("py-good")
	mkFile(filepath.Join(pyGood, ".venv", "pyvenv.cfg"))
	mkFile(filepath.Join(pyGood, "requirements.txt"))
	touchTree(pyGood, oldTS)

	pyBad := mkRepo("py-bad")
	mkFile(filepath.Join(pyBad, ".venv", "notes.txt"))
	mkFile(filepath.Join(pyBad, "requirements.txt"))
	touchTree(pyBad, oldTS)

	// 4. Rust target + committed Pods.
	rustAndPods := mkRepo("rust-pods")
	mkFile(filepath.Join(rustAndPods, "Cargo.toml"))
	mkFile(filepath.Join(rustAndPods, "target", "debug.bin"))
	mkFile(filepath.Join(rustAndPods, "Podfile"))
	mkFile(filepath.Join(rustAndPods, "Pods", "Manifest.lock"))
	touchTree(rustAndPods, oldTS)

	// 5. Active repo: root & .git are old, but src/components/App.tsx edited 1 day ago.
	active := mkRepo("active-app")
	mkFile(filepath.Join(active, "package.json"))
	mkFile(filepath.Join(active, "node_modules", "pkg.js"))
	mkFile(filepath.Join(active, "src", "components", "App.tsx"))
	touchTree(active, oldTS)
	_ = os.Chtimes(filepath.Join(active, "src", "components", "App.tsx"), recentTS, recentTS)

	// 5b. Active repo with huge early assets/ folder (550 files) must not starve src/.
	starve := mkRepo("starve-app")
	mkFile(filepath.Join(starve, "package.json"))
	mkFile(filepath.Join(starve, "node_modules", "pkg.js"))
	for i := 0; i < 550; i++ {
		mkFile(filepath.Join(starve, "assets", "f"+strings.Repeat("0", 3-len(strconv.Itoa(i)))+strconv.Itoa(i)+".png"))
	}
	mkFile(filepath.Join(starve, "src", "App.tsx"))
	touchTree(starve, oldTS)
	_ = os.Chtimes(filepath.Join(starve, "src", "App.tsx"), recentTS, recentTS)

	// 5c. Active linked worktree whose .git is a gitdir: file with recent index.
	wtActive := filepath.Join(root, "wt-active")
	wtGitDir := filepath.Join(home, "main-gitdir", "worktrees", "wt-active")
	mkFile(filepath.Join(wtGitDir, "HEAD"))
	mkFile(filepath.Join(wtGitDir, "index"))
	mkFile(filepath.Join(wtActive, "package.json"))
	mkFile(filepath.Join(wtActive, "node_modules", "pkg.js"))
	if err := os.WriteFile(filepath.Join(wtActive, ".git"), []byte("gitdir: "+wtGitDir+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	touchTree(wtActive, oldTS)
	touchTree(wtGitDir, oldTS)
	_ = os.Chtimes(filepath.Join(wtGitDir, "index"), recentTS, recentTS)

	// 6. Cleanable worktree skipped to avoid double-counting.
	wt := mkRepo("wt-skip")
	mkFile(filepath.Join(wt, "package.json"))
	mkFile(filepath.Join(wt, "node_modules", "w.js"))
	touchTree(wt, oldTS)

	// 7. Held node_modules in idle repo.
	heldRepo := mkRepo("held-app")
	mkFile(filepath.Join(heldRepo, "package.json"))
	heldNM := filepath.Join(heldRepo, "node_modules")
	mkFile(filepath.Join(heldNM, "open.js"))
	touchTree(heldRepo, oldTS)

	r := &systest.Runner{Outputs: map[string]string{
		"git -C " + mono + " -c core.fsmonitor=false ls-files -- :(literal)node_modules":          "",
		"git -C " + mono + " -c core.fsmonitor=false ls-files -- :(literal)apps/web/node_modules": "",
		"git -C " + gradle + " -c core.fsmonitor=false ls-files -- :(literal)build":               "",
		"git -C " + pyGood + " -c core.fsmonitor=false ls-files -- :(literal).venv":               "",
		"git -C " + rustAndPods + " -c core.fsmonitor=false ls-files -- :(literal)target":         "",
		"git -C " + rustAndPods + " -c core.fsmonitor=false ls-files -- :(literal)Pods":           "Pods/Manifest.lock\n",
		"git -C " + heldRepo + " -c core.fsmonitor=false ls-files -- :(literal)node_modules":      "",
	}}
	h := systest.Host(home, r, now)
	h.DirSize = func(string) int64 { return 200 << 20 }
	of := parseLsof([]byte("p42\nn" + filepath.Join(heldNM, "open.js") + "\n"))

	got := map[string]finding.Finding{}
	for _, f := range depFindings(context.Background(), h, []string{root}, map[string]bool{wt: true}, of, nil) {
		got[f.Target] = f
	}

	for _, want := range []string{
		filepath.Join(mono, "node_modules"),
		filepath.Join(mono, "apps", "web", "node_modules"),
		filepath.Join(gradle, "build"),
		filepath.Join(pyGood, ".venv"),
		filepath.Join(rustAndPods, "target"),
	} {
		if f := got[want]; f.Status != finding.Cleanable || f.Action != finding.Delete {
			t.Errorf("%s: want Cleanable/Delete, got %+v", want, f)
		}
	}
	if f := got[filepath.Join(rustAndPods, "Pods")]; f.Status != finding.Keep {
		t.Errorf("git-tracked Pods must be Keep, got %+v", f)
	}
	if f := got[heldNM]; f.Status != finding.InUse {
		t.Errorf("open node_modules must be InUse, got %+v", f)
	}
	for _, forbidden := range []string{
		filepath.Join(plainBuild, "build"),
		filepath.Join(pyBad, ".venv"),
		filepath.Join(active, "node_modules"),
		filepath.Join(starve, "node_modules"),
		filepath.Join(wtActive, "node_modules"),
		filepath.Join(wt, "node_modules"),
	} {
		if _, ok := got[forbidden]; ok {
			t.Errorf("%s must not be offered", forbidden)
		}
	}
}

// A repo too big to check fully must count as active, never as idle.
func TestRepoLastActivityFailsClosedOverBudget(t *testing.T) {
	old := repoActivityMaxEntries
	repoActivityMaxEntries = 3
	defer func() { repoActivityMaxEntries = old }()
	repo := t.TempDir()
	past := time.Now().Add(-90 * 24 * time.Hour)
	for i := 0; i < 5; i++ {
		p := filepath.Join(repo, "f"+strconv.Itoa(i))
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(p, past, past)
	}
	_ = os.Chtimes(repo, past, past)
	if idle := time.Since(repoLastActivity(repo, time.Now())); idle > time.Hour {
		t.Fatalf("idle = %s, want about 0 when the entry budget runs out", idle)
	}
}

// Xcode build folders are offered on their own when something else in the same
// session is in use. Found 2027-01-01: a forgotten emulator jar hid 12.8 GB.
func TestScratchOffersIdleXcodeBuildsInHeldSession(t *testing.T) {
	h := systest.Host(t.TempDir(), &systest.Runner{}, now)
	pad := filepath.Join(h.ClaudeTmp(), "s", "555", "scratchpad")
	file := func(p string, size int) string {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, make([]byte, size), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	build := func(name string) string {
		dir := filepath.Join(pad, name)
		file(filepath.Join(dir, "info.plist"), 10)
		file(filepath.Join(dir, "ModuleCache.noindex", "a.pcm"), 10)
		file(filepath.Join(dir, "Build", "app.o"), 60<<20)
		return dir
	}
	idle, held, recent := build("dd-idle"), build("dd-held"), build("dd-recent")
	plain := filepath.Dir(file(filepath.Join(pad, "results", "big.bin"), 60<<20))
	jar := file(filepath.Join(pad, "home", "emulator.jar"), 10)
	old := now.Add(-30 * time.Hour)
	if err := filepath.WalkDir(h.ClaudeTmp(), func(p string, _ os.DirEntry, _ error) error {
		return os.Chtimes(p, old, old)
	}); err != nil {
		t.Fatal(err)
	}
	fresh := now.Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(recent, "Build", "app.o"), fresh, fresh); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(pad, "dd-link")
	if err := os.Symlink(idle, link); err != nil {
		t.Fatal(err)
	}

	of := parseLsof([]byte("p9\nn" + jar + "\nn" + filepath.Join(held, "Build", "app.o") + "\n"))
	got := map[string]finding.Finding{}
	for _, f := range scratchFindings(h, of, nil) {
		got[f.Target] = f
	}
	if f := got[idle]; f.Status != finding.Cleanable || f.Action != finding.Trash {
		t.Errorf("idle Xcode build must be offered: %+v", f)
	}
	for _, p := range []string{held, recent, plain, link} {
		if f, ok := got[p]; ok {
			t.Errorf("%s must not be offered: %+v", filepath.Base(p), f)
		}
	}
	if f := got[filepath.Dir(pad)]; f.Status != finding.InUse {
		t.Errorf("the session itself stays in use: %+v", f)
	}
	// Without lsof nothing may be cleanable.
	for _, f := range scratchFindings(h, nil, ErrNoOpenFiles) {
		if f.Status == finding.Cleanable {
			t.Errorf("offered without lsof: %+v", f)
		}
	}
	// A free session is offered whole, not twice.
	if fs := scratchFindings(h, &OpenFiles{}, nil); len(fs) != 1 {
		t.Errorf("free session must be one finding, got %d", len(fs))
	}
}

func TestClangModuleCache(t *testing.T) {
	h := systest.Host(t.TempDir(), &systest.Runner{}, now)
	if p := ClangModuleCachePath(h); p != "" {
		t.Fatalf("a temp folder not named T gives no cache path, got %q", p)
	}
	h.UserTmpDir = filepath.Join(h.Home, "T") + "/" // $TMPDIR ends with a slash
	p := filepath.Join(h.Home, "C", "clang", "ModuleCache")
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
	h.DirSize = func(string) int64 { return 200 << 20 }
	status := func(args string) finding.Status {
		for _, f := range tempCacheFindings(h, []proc{{PID: 7, UID: 501, Args: args}}, &OpenFiles{}, nil) {
			if f.Target == p {
				return f.Status
			}
		}
		return ""
	}
	for args, want := range map[string]finding.Status{
		"/usr/bin/zsh":   finding.Cleanable,
		"vim /tmp/clang": finding.Cleanable,
		"/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/clang -c a.m":      finding.InUse,
		"/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/swift-frontend -c": finding.InUse,
		"xcodebuild build": finding.InUse,
	} {
		if got := status(args); got != want {
			t.Errorf("%q: got %q, want %q", args, got, want)
		}
	}
}

// User data must never come back to the cache list (review 2027-01-01).
func TestUserDataIsNotACache(t *testing.T) {
	for _, c := range CacheDirs {
		if strings.Contains(c.Rel, "vm_bundles") || strings.Contains(c.Rel, "snapshots") {
			t.Errorf("%s holds data that cannot be rebuilt", c.Rel)
		}
	}
}

func TestReadOpenFilesCutShort(t *testing.T) {
	for _, script := range []string{"printf 'p1\\nn/a/b\\n'; kill -9 $$", "printf 'p1\\nn/a/b\\n'; exit 1"} {
		out, err := exec.Command("/bin/sh", "-c", script).Output()
		r := &fixedRunner{out, err}
		h := systest.Host(t.TempDir(), &systest.Runner{}, now)
		h.Run = r
		_, got := ReadOpenFiles(context.Background(), h)
		if killed := strings.Contains(script, "kill"); (got != nil) != killed {
			t.Errorf("%q: err = %v, want an error only when lsof was killed", script, got)
		}
	}
}

type fixedRunner struct {
	out []byte
	err error
}

func (r *fixedRunner) Run(context.Context, string, ...string) ([]byte, error) { return r.out, r.err }

// Real lsof: an open folder is found whatever its case, and with non-ASCII
// names even when the caller has no locale, as in the menu bar app.
func TestHoldsRealLsof(t *testing.T) {
	for _, k := range []string{"LANG", "LC_ALL", "LC_CTYPE"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	base, _ := filepath.EvalSymlinks(t.TempDir())
	dir := filepath.Join(base, "Projects", "çalışma")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sleep", "30")
	cmd.Dir = dir
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	h := systest.Host(base, &systest.Runner{Fallback: sys.Exec{}}, now)
	h.UID = os.Getuid()
	of, err := ReadOpenFiles(context.Background(), h)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, filepath.Join(base, "projects", "çalışma")} {
		if held, _ := of.Holds(p); !held {
			t.Errorf("%s is held but reads as free", p)
		}
	}
}

func TestCheckDepDir(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	repo := filepath.Join(root, "app")
	file := func(rel string) string {
		p := filepath.Join(repo, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	file(".git/HEAD")
	file("package.json")
	file("node_modules/a.js")
	deep := file("apps/web/src/components/ui/App.tsx")
	age := func(d time.Duration) {
		_ = filepath.WalkDir(repo, func(p string, _ os.DirEntry, _ error) error {
			return os.Chtimes(p, now.Add(-d), now.Add(-d))
		})
	}
	r := &systest.Runner{Outputs: map[string]string{"git -C " + repo + " -c core.fsmonitor=false ls-files -- :(literal)node_modules": ""}}
	h := systest.Host(root, r, now)
	h.DirSize = func(string) int64 { return 200 << 20 }
	check := func(of *OpenFiles, ofErr error) finding.Status {
		st, _ := CheckDepDir(context.Background(), h, []string{root}, repo, "node_modules", of, ofErr)
		return st
	}
	age(30 * 24 * time.Hour)
	if st := check(&OpenFiles{}, nil); st != finding.Cleanable {
		t.Fatalf("idle repo: %s", st)
	}
	// A server running from the repo root, nothing open in node_modules.
	server := parseLsof([]byte("p8\nn" + repo + "\n"))
	if st := check(server, nil); st != finding.InUse {
		t.Errorf("running repo: %s", st)
	}
	for _, f := range depFindings(context.Background(), h, []string{root}, nil, server, nil) {
		if f.Status == finding.Cleanable {
			t.Errorf("scan offers deps of a running repo: %+v", f)
		}
	}
	// A server running from a repo around this one counts too.
	r.Outputs["git -C "+filepath.Join(repo, "sub")+" -c core.fsmonitor=false ls-files -- :(literal)node_modules"] = ""
	file("sub/.git/HEAD")
	file("sub/node_modules/b.js")
	age(30 * 24 * time.Hour)
	if st, _ := CheckDepDir(context.Background(), h, []string{root}, filepath.Join(repo, "sub"), "node_modules", server, nil); st != finding.InUse {
		t.Errorf("nested repo of a running one: %s", st)
	}
	if st, why := CheckDepDir(context.Background(), h, []string{root}, filepath.Join(repo, "sub"), "node_modules", &OpenFiles{}, nil); st != finding.Cleanable {
		t.Errorf("idle nested repo: %s %s", st, why)
	}
	if st := check(nil, ErrNoOpenFiles); st == finding.Cleanable {
		t.Error("without lsof nothing may go")
	}
	_ = os.Chtimes(deep, now.Add(-time.Minute), now.Add(-time.Minute))
	if st := check(&OpenFiles{}, nil); st != finding.Keep {
		t.Errorf("deep edit a minute ago: %s", st)
	}
	file("node_modules/src/pkg/.git/HEAD")
	age(30 * 24 * time.Hour)
	if st := check(&OpenFiles{}, nil); st != finding.Keep {
		t.Errorf("git checkout inside deps: %s", st)
	}
}

// A nested worktree is judged by its own git activity, not its parent's, and a
// repo with thousands of folders does not hide the next one.
func TestDepFindingsNestedAndMany(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	file := func(p string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	outer, last := filepath.Join(root, "a-outer"), filepath.Join(root, "z-last")
	nested := filepath.Join(outer, "wt")
	for _, r := range []string{outer, nested, last} {
		file(filepath.Join(r, ".git", "logs", "HEAD"))
		file(filepath.Join(r, "package.json"))
		file(filepath.Join(r, "node_modules", "a.js"))
	}
	for i := 0; i < 2100; i++ {
		if err := os.MkdirAll(filepath.Join(outer, "src", strconv.Itoa(i)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	old := now.Add(-30 * 24 * time.Hour)
	_ = filepath.WalkDir(root, func(p string, _ os.DirEntry, _ error) error { return os.Chtimes(p, old, old) })
	_ = os.Chtimes(filepath.Join(nested, ".git", "logs", "HEAD"), now, now)
	r := &systest.Runner{Outputs: map[string]string{}}
	for _, d := range []string{outer, nested, last} {
		r.Outputs["git -C "+d+" -c core.fsmonitor=false ls-files -- :(literal)node_modules"] = ""
	}
	h := systest.Host(root, r, now)
	h.DirSize = func(string) int64 { return 200 << 20 }
	got := map[string]bool{}
	for _, f := range depFindings(context.Background(), h, []string{root}, nil, &OpenFiles{}, nil) {
		got[filepath.Dir(f.Target)] = f.Status == finding.Cleanable
	}
	if !got[outer] || !got[last] || got[nested] {
		t.Errorf("want outer and last offered, nested not: %v", got)
	}
}

func TestVenvNeedsAManifest(t *testing.T) {
	repo := t.TempDir()
	venv := filepath.Join(repo, ".venv")
	_ = os.MkdirAll(venv, 0o755)
	_ = os.WriteFile(filepath.Join(venv, "pyvenv.cfg"), nil, 0o644)
	if hasDepMarker(venv, repo) {
		t.Error("a venv filled by hand cannot be rebuilt")
	}
	_ = os.WriteFile(filepath.Join(repo, "pyproject.toml"), nil, 0o644)
	if !hasDepMarker(venv, repo) {
		t.Error("pyproject.toml can rebuild it")
	}
}

func TestScratchSizeOfSparseFile(t *testing.T) {
	h := systest.Host(t.TempDir(), &systest.Runner{}, now)
	pad := filepath.Join(h.ClaudeTmp(), "s", "9", "scratchpad")
	if err := os.MkdirAll(pad, 0o755); err != nil {
		t.Fatal(err)
	}
	img := filepath.Join(pad, "disk.img")
	if err := os.WriteFile(img, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(img, 10<<30); err != nil {
		t.Fatal(err)
	}
	if n, _, _ := sizeWithBiggest(h, filepath.Dir(pad)); n != 0 {
		t.Errorf("empty sparse file counted as %d bytes", n)
	}
}

// A runtime that is not ready neither goes nor makes an older one superseded.
func TestSimRuntimeNotReady(t *testing.T) {
	const a, b = "11111111-1111-1111-1111-111111111111", "33333333-3333-3333-3333-333333333333"
	rt := func(id, version, state, deletable string) string {
		return `"` + id + `":{"identifier":"` + id + `","platformIdentifier":"p.ios","runtimeIdentifier":"r` + version + `","version":"` + version + `","sizeBytes":9000000000,"state":"` + state + `","deletable":` + deletable + `}`
	}
	r := &systest.Runner{Outputs: map[string]string{"xcrun simctl list devices booted -j": `{"devices":{}}`}}
	h := systest.Host(t.TempDir(), r, now)
	h.Has = func(string) bool { return true }
	for _, c := range []struct{ newer, older string }{
		{rt(a, "27.10", "Downloading", "true"), rt(b, "27.2", "Ready", "true")},
		{rt(a, "27.10", "Ready", "true"), rt(b, "27.2", "Unusable", "true")},
		{rt(a, "27.10", "Ready", "true"), rt(b, "27.2", "Ready", "false")},
	} {
		r.Outputs["xcrun simctl runtime list -j"] = "{" + c.newer + "," + c.older + "}"
		if fs := simulatorFindings(context.Background(), h, &OpenFiles{}, nil); len(fs) != 0 {
			t.Errorf("offered %+v", fs)
		}
		if _, err := CheckSimRuntimeDeletable(context.Background(), h, b); err == nil {
			t.Errorf("delete allowed for %s", c.older)
		}
	}
	// No mount path: without lsof it still counts as in use.
	r.Outputs["xcrun simctl runtime list -j"] = "{" + rt(a, "27.10", "Ready", "true") + "," + rt(b, "27.2", "Ready", "true") + "}"
	fs := simulatorFindings(context.Background(), h, nil, ErrNoOpenFiles)
	if len(fs) != 1 || fs[0].Status != finding.InUse {
		t.Errorf("want in use without lsof, got %+v", fs)
	}
}

func TestPinnedNightlyStays(t *testing.T) {
	old := "nightly-2025-07-25-aarch64-apple-darwin"
	r := &systest.Runner{Outputs: map[string]string{"rustup override list": "no overrides\n"}}
	h := systest.Host(t.TempDir(), r, now)
	h.Has = func(string) bool { return true }
	h.DirSize = func(string) int64 { return 1 << 30 }
	if err := os.MkdirAll(filepath.Join(h.RustupDir(), "toolchains", old), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, mark := range []string{"(default)", "(active)"} {
		r.Outputs["rustup toolchain list"] = old + " " + mark + "\nnightly-2026-09-23-aarch64-apple-darwin\n"
		if fs := rustupFindings(context.Background(), h, &OpenFiles{}, nil); len(fs) != 0 {
			t.Errorf("%s offered: %+v", mark, fs)
		}
		if _, err := CheckRustupRemovable(context.Background(), h, old); err == nil {
			t.Errorf("%s may be removed", mark)
		}
	}
}
