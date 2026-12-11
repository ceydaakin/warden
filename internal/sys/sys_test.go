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
