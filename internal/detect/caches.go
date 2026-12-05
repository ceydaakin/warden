package detect

import (
	"os"
	"path/filepath"

	"github.com/ceydaakin/warden/internal/finding"
	"github.com/ceydaakin/warden/internal/sys"
)

// CacheDir is a developer cache that its tool rebuilds on the next run, so
// deleting it costs time, never data. Paths are relative to the home folder.
type CacheDir struct{ Name, Rel string }

var CacheDirs = []CacheDir{
	{"npm cache", ".npm/_cacache"},
	{"Gradle caches", ".gradle/caches"},
	{"Xcode DerivedData", "Library/Developer/Xcode/DerivedData"},
	{"Simulator caches", "Library/Developer/CoreSimulator/Caches"},
	{"CocoaPods cache", "Library/Caches/CocoaPods"},
	{"Homebrew downloads", "Library/Caches/Homebrew"},
	{"pip cache", "Library/Caches/pip"},
	{"Yarn cache", "Library/Caches/Yarn"},
	{"Go build cache", "Library/Caches/go-build"},
	{"Bun cache", ".bun/install/cache"},
	{"pnpm store", "Library/pnpm/store"},
}

const cacheMinBytes = 100 << 20

func cacheFindings(h *sys.Host, of *OpenFiles, ofErr error) []finding.Finding {
	var out []finding.Finding
	for _, c := range CacheDirs {
		p := filepath.Join(h.Home, c.Rel)
		if st, err := os.Lstat(p); err != nil || !st.IsDir() {
			continue
		}
		size := h.DirSize(p)
		if size < cacheMinBytes {
			continue
		}
		f := finding.Finding{
			ID:        finding.NewID(finding.Cache, p),
			Kind:      finding.Cache,
			Title:     c.Name,
			Reason:    "rebuilt automatically on the next build",
			Target:    p,
			Bytes:     size,
			Status:    finding.Cleanable,
			Action:    finding.Delete,
			Signature: "cache:" + c.Name,
		}
		if held, pid := holds(of, ofErr, p); held {
			f.Status, f.Reason = finding.InUse, inUseReason(pid, ofErr)
		}
		out = append(out, f)
	}
	return out
}
