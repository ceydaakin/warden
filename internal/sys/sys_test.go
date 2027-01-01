package sys

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// A file hard-linked from elsewhere frees nothing when the folder goes, so it
// is not counted. Found 2026-12-11: conda's pkgs showed 9.7 GB, but 8 GB of
// it was shared with the environments and only 1.6 GB could be freed.
func TestDirSizeSkipsHardLinkedFiles(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "cache")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "own"), make([]byte, 1000), 0o644); err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(dir, "shared")
	if err := os.WriteFile(shared, make([]byte, 5000), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(shared, filepath.Join(root, "env-copy")); err != nil {
		t.Fatal(err)
	}
	if got := DirSize(dir); got != 1000 {
		t.Fatalf("DirSize = %d, want 1000 (the hard-linked file frees nothing)", got)
	}
}

// Both links inside the folder: deleting it frees the file, so it counts once.
func TestDirSizeCountsLinksThatStayInside(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	if err := os.WriteFile(a, make([]byte, 3000), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(a, filepath.Join(dir, "b")); err != nil {
		t.Fatal(err)
	}
	if got := DirSize(dir); got != 3000 {
		t.Fatalf("DirSize = %d, want 3000", got)
	}
}

// Past the cap, hard-linked files are not tracked and count as not freeable,
// so memory stays bounded and the number stays conservative.
func TestDirSizeLinkCap(t *testing.T) {
	old := maxLinkedFiles
	maxLinkedFiles = 1
	defer func() { maxLinkedFiles = old }()
	root := t.TempDir()
	dir := filepath.Join(root, "cache")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// "a" links outside, so it fills the one slot for the whole walk.
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, make([]byte, 100), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(a, filepath.Join(root, "outside")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(b, filepath.Join(dir, "b2")); err != nil {
		t.Fatal(err)
	}
	if got := DirSize(dir); got != 0 {
		t.Fatalf("DirSize = %d, want 0 (b is past the cap)", got)
	}
	maxLinkedFiles = 2
	if got := DirSize(dir); got != 100 {
		t.Fatalf("DirSize = %d, want 100 with room for b", got)
	}
}

// Nested .git objects are the main repo's, not freed by deleting a worktree
// folder, and walking them is what woke Spotlight during a scan.
func TestDirSizeSkipsGitDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "keep"), make([]byte, 1000), 0o644); err != nil {
		t.Fatal(err)
	}
	git := filepath.Join(dir, ".git", "objects")
	if err := os.MkdirAll(git, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(git, "pack"), make([]byte, 8000), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := DirSize(dir); got != 1000 {
		t.Fatalf("DirSize = %d, want 1000 (skipped .git)", got)
	}
}

func TestDirSizeSkipsSpotlightDirs(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "keep"), make([]byte, 500), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".Trash", ".Spotlight-V100", ".fseventsd", ".DocumentRevisions-V100"} {
		p := filepath.Join(dir, name)
		if err := os.Mkdir(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "blob"), make([]byte, 4000), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := DirSize(dir); got != 500 {
		t.Fatalf("DirSize = %d, want 500 (skipped indexer dirs)", got)
	}
}

func TestDirSizeFileCap(t *testing.T) {
	old := maxWalkFiles
	maxWalkFiles = 1
	defer func() { maxWalkFiles = old }()
	dir := t.TempDir()
	for _, name := range []string{"a", "b"} {
		if err := os.WriteFile(filepath.Join(dir, name), make([]byte, 100), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := DirSize(dir); got != 100 {
		t.Fatalf("DirSize = %d, want 100 (second file past the cap)", got)
	}
}

// A sparse file frees only its allocated blocks. Found 2026-12-30: Xcode's
// CompilationCache maps 37 GB of nominal size onto 3 MB of disk, so
// DerivedData showed 47.5 GB instead of about 7 GB.
func TestDirSizeCountsSparseFilesByAllocatedBlocks(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "sparse"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(1 << 30); err != nil {
		t.Fatal(err)
	}
	if got := DirSize(dir); got > 1<<20 {
		t.Fatalf("DirSize = %d, want under 1 MB for an empty sparse file", got)
	}
}

// An APFS clone shares its blocks with the original, so deleting it frees
// nothing. Found 2027-01-01: 11 Chrome code_sign_clone folders showed 17 GB in
// du and owned 0 bytes.
func TestDirSizeSkipsAPFSClones(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "cache")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	const size = 1 << 20
	writeSynced(t, filepath.Join(dir, "own"), size)
	orig := filepath.Join(root, "orig")
	writeSynced(t, orig, size)
	if out, err := exec.Command("/bin/cp", "-c", orig, filepath.Join(dir, "clone")).CombinedOutput(); err != nil {
		t.Skipf("no clone support on this volume: %s", out)
	}
	if got := DirSize(dir); got != size {
		t.Fatalf("DirSize = %d, want %d (the clone frees nothing)", got, size)
	}
	// With the original gone the clone owns its blocks, so it counts.
	if err := os.Remove(orig); err != nil {
		t.Fatal(err)
	}
	if got := DirSize(dir); got != 2*size {
		t.Fatalf("DirSize = %d, want %d once the original is deleted", got, 2*size)
	}
}

// writeSynced writes real data and flushes it, so APFS has allocated blocks.
func writeSynced(t *testing.T, p string, n int) {
	t.Helper()
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(bytes.Repeat([]byte("warden!\n"), n/8)); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
}

// A caller's deadline replaces Exec's probe limit, so a long prune survives.
func TestExecDeadline(t *testing.T) {
	e := Exec{Timeout: 50 * time.Millisecond}
	if _, err := e.Run(context.Background(), "/bin/sleep", "0.3"); err == nil {
		t.Error("a probe must be cut off")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := e.Run(ctx, "/bin/sleep", "0.3"); err != nil {
		t.Errorf("killed despite a longer deadline: %v", err)
	}
}
