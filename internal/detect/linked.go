package detect

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// linkedReason says why deleting cache p would break installed environments,
// or "" when it would not. Conda and uv can be set to symlink packages out of
// their cache instead of hard-linking or cloning them; a symlink leaves the
// file's link count at 1, so the size check cannot see it. conda clean skips
// such package folders (get_softlinked_package_dirs) and uv's docs say
// clearing the cache in symlink mode breaks every installed package.
func linkedReason(home string, c CacheDir, p string) string {
	switch c.Name {
	case "conda package cache":
		if condaSoftlinked(home, filepath.Dir(p)) {
			return "environments are symlinked into it (conda softlinks), so deleting it would break them"
		}
	case "uv cache":
		if uvSymlinkMode() {
			return "uv link-mode is symlink, so deleting it would break installed packages"
		}
	}
	return ""
}

// condaLinkSoftlink is conda's LinkType.softlink in conda-meta records.
const condaLinkSoftlink = 2

// condaSoftlinked reports whether any known environment has a package record
// linked by softlink: the base env, envs under root, and every prefix conda
// lists in ~/.conda/environments.txt (envs made with --prefix live elsewhere).
func condaSoftlinked(home, root string) bool {
	metas := []string{filepath.Join(root, "conda-meta")}
	envs, _ := filepath.Glob(filepath.Join(root, "envs", "*", "conda-meta"))
	metas = append(metas, envs...)
	if b, err := os.ReadFile(filepath.Join(home, ".conda", "environments.txt")); err == nil {
		for _, prefix := range strings.Split(string(b), "\n") {
			if prefix = strings.TrimSpace(prefix); filepath.IsAbs(prefix) {
				metas = append(metas, filepath.Join(prefix, "conda-meta"))
			}
		}
	}
	for _, dir := range metas {
		records, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		for _, r := range records {
			b, err := os.ReadFile(r)
			if err != nil {
				continue
			}
			var rec struct {
				Link struct {
					Type int `json:"type"`
				} `json:"link"`
			}
			if json.Unmarshal(b, &rec) == nil && rec.Link.Type == condaLinkSoftlink {
				return true
			}
		}
	}
	return false
}

// uvSystemConfig is uv's system-wide config; tests point it elsewhere.
var uvSystemConfig = "/etc/uv/uv.toml"

// uvSymlinkMode reads UV_LINK_MODE, then the user and system uv.toml. A
// project's own pyproject.toml can also set it; that is not checked (README).
func uvSymlinkMode() bool {
	if m, ok := os.LookupEnv("UV_LINK_MODE"); ok {
		return m == "symlink"
	}
	cfg := os.Getenv("XDG_CONFIG_HOME")
	if cfg == "" {
		home, _ := os.UserHomeDir()
		cfg = filepath.Join(home, ".config")
	}
	for _, f := range []string{filepath.Join(cfg, "uv", "uv.toml"), uvSystemConfig} {
		if uvTomlLinkMode(f) == "symlink" {
			return true
		}
	}
	return false
}

// uvTomlLinkMode returns the top-level link-mode value of a uv.toml, read as
// plain `key = "value"` lines (warden has no TOML dependency).
func uvTomlLinkMode(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			return "" // past the top-level keys
		}
		key, val, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(key) == "link-mode" {
			v, _, _ := strings.Cut(strings.TrimSpace(val), "#")
			return strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return ""
}
