package sys

import (
	"os"
	"path/filepath"
	"testing"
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
