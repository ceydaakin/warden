package detect

import (
	"os"
	"path/filepath"

	"github.com/ceydaakin/warden/internal/finding"
	"github.com/ceydaakin/warden/internal/sys"
)

// CacheDir is a developer cache that its tool rebuilds on the next run, so
// deleting it costs time, never data. Paths are relative to the home folder.
// Reason overrides the default "rebuilt on the next build" text.
type CacheDir struct{ Name, Rel, Reason string }

var CacheDirs = []CacheDir{
	{"npm cache", ".npm/_cacache", ""},
	{"Gradle caches", ".gradle/caches", ""},
	{"Xcode DerivedData", "Library/Developer/Xcode/DerivedData", ""},
	{"Simulator caches", "Library/Developer/CoreSimulator/Caches", ""},
	{"CocoaPods cache", "Library/Caches/CocoaPods", ""},
	{"Homebrew downloads", "Library/Caches/Homebrew", ""},
	{"pip cache", "Library/Caches/pip", ""},
	{"Yarn cache", "Library/Caches/Yarn", ""},
	{"Go build cache", "Library/Caches/go-build", ""},
	{"Bun cache", ".bun/install/cache", ""},
	{"pnpm store", "Library/pnpm/store", ""},
	// Added 2026-12-11: missed by the first real cleanup (about 14 GB freeable here).
	{"conda package cache", "miniconda3/pkgs", ""},
	{"conda package cache", "anaconda3/pkgs", ""},
	{"conda package cache", "miniforge3/pkgs", ""},
	{"Go module cache", "go/pkg/mod", ""},
	{"uv cache", ".cache/uv", ""},
	{"iOS DeviceSupport", "Library/Developer/Xcode/iOS DeviceSupport", "Xcode copies it again when an iPhone is next connected"},
	// Added 2026-12-19: this machine had ~9 GB here that the first lists missed.
	{"npx cache", ".npm/_npx", "rebuilt the next time npx runs a package"},
	{"Gradle wrapper dist", ".gradle/wrapper", ""},
	{"Maven repository", ".m2/repository", ""},
	{"pub cache", ".pub-cache", "Dart and Flutter re-fetch packages on the next pub get"},
	{"Playwright browsers", "Library/Caches/ms-playwright", "Playwright downloads them again on the next test run"},
	{"Hugging Face hub cache", ".cache/huggingface/hub", "models download again when needed"},
	{"Hugging Face datasets cache", ".cache/huggingface/datasets", "datasets download again when needed"},
	{"CocoaPods repos", ".cocoapods/repos", ""},
	{"pip cache", ".cache/pip", ""},
	{"Firebase emulators cache", ".cache/firebase", ""},
	// Added 2026-12-21: missed by the real cleanup on this machine (~113 GB total).
	{"VS Code extension installers", "Library/Application Support/Code/CachedExtensionVSIXs", "downloaded VSIX packages already installed"},
	{"Google Chrome cache", "Library/Caches/Google/Chrome", "browser cache only; bookmarks, logins and history stay"},
	{"dotslash cache", "Library/Caches/dotslash", "re-downloaded automatically on next use"},
	// Not here on purpose: Claude's vm_bundles (holds Cowork session data) and
	// Cursor's snapshots (agent checkpoints). Neither can be rebuilt.
	{"Claude Desktop cache", "Library/Application Support/Claude/Cache.noindex", ""},
	{"Cursor cached data", "Library/Application Support/Cursor/CachedData", ""},
	{"Node cache", ".cache/node", ""},
	{"MongoDB binaries cache", ".cache/mongodb-binaries", "re-downloaded by test runners when needed"},
	{"Chrome DevTools MCP cache", ".cache/chrome-devtools-mcp", ""},
	{"Electron download cache", "Library/Caches/electron", ""},
	{"node-gyp cache", "Library/Caches/node-gyp", ""},
	{"Loom updater cache", "Library/Caches/loom-updater", ""},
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
		reason := c.Reason
		if reason == "" {
			reason = "rebuilt automatically on the next build"
		}
		f := finding.Finding{
			ID:        finding.NewID(finding.Cache, p),
			Kind:      finding.Cache,
			Title:     c.Name,
			Reason:    reason,
			Target:    p,
			Bytes:     size,
			Status:    finding.Cleanable,
			Action:    finding.Delete,
			Signature: "cache:" + c.Name,
		}
		if why := linkedReason(h.Home, c, p); why != "" {
			f.Status, f.Reason = finding.Keep, why
		} else if held, pid := holds(of, ofErr, p); held {
			f.Status, f.Reason = finding.InUse, inUseReason(pid, ofErr)
		}
		out = append(out, f)
	}
	return out
}
