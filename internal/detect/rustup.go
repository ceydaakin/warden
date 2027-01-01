package detect

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ceydaakin/warden/internal/finding"
	"github.com/ceydaakin/warden/internal/sys"
)

var datedNightlyRe = regexp.MustCompile(`^nightly-(\d{4}-\d{2}-\d{2})-([A-Za-z0-9._-]+)$`)

type rustupToolchain struct {
	Name   string
	Date   string // YYYY-MM-DD for dated nightlies, "" otherwise
	Triple string
	Pinned bool // marked (default), (active), or (override) in toolchain list
}

func readRustup(ctx context.Context, h *sys.Host) ([]rustupToolchain, map[string]bool, error) {
	tcOut, err := h.Run.Run(ctx, "rustup", "toolchain", "list")
	if err != nil {
		return nil, nil, err
	}
	ovOut, err := h.Run.Run(ctx, "rustup", "override", "list")
	if err != nil {
		return nil, nil, err
	}

	var list []rustupToolchain
	for _, line := range strings.Split(string(tcOut), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		name := fields[0]
		rest := strings.ToLower(strings.Join(fields[1:], " "))
		pinned := strings.Contains(rest, "default") || strings.Contains(rest, "active") || strings.Contains(rest, "override")
		tc := rustupToolchain{Name: name, Pinned: pinned}
		if m := datedNightlyRe.FindStringSubmatch(name); m != nil {
			tc.Date, tc.Triple = m[1], m[2]
		}
		list = append(list, tc)
	}

	overrides := map[string]bool{}
	for _, line := range strings.Split(string(ovOut), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.EqualFold(line, "no overrides") {
			continue
		}
		// Format is "<path>\t<toolchain>" or "<path>  <toolchain>".
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			overrides[fields[len(fields)-1]] = true
		}
	}
	return list, overrides, nil
}

func newestNightlyByTriple(list []rustupToolchain) map[string]rustupToolchain {
	newest := map[string]rustupToolchain{}
	for _, tc := range list {
		if tc.Date == "" {
			continue
		}
		cur, ok := newest[tc.Triple]
		if !ok || tc.Date > cur.Date {
			newest[tc.Triple] = tc
		}
	}
	return newest
}

// CheckRustupRemovable re-verifies right before uninstall that name is a dated
// nightly that is installed, not default/active/overridden, and superseded by a
// newer dated nightly for the same target triple.
func CheckRustupRemovable(ctx context.Context, h *sys.Host, name string) (string, error) {
	if !datedNightlyRe.MatchString(name) || strings.Contains(name, "..") {
		return "", fmt.Errorf("toolchain %q is not a dated nightly", name)
	}
	list, overrides, err := readRustup(ctx, h)
	if err != nil {
		return "", fmt.Errorf("could not list rustup toolchains: %w", err)
	}
	newest := newestNightlyByTriple(list)
	for _, tc := range list {
		if tc.Name != name {
			continue
		}
		if tc.Pinned {
			return "", fmt.Errorf("toolchain %s is active, default, or overridden", name)
		}
		if overrides[name] {
			return "", fmt.Errorf("toolchain %s is referenced by a rustup override", name)
		}
		if n, ok := newest[tc.Triple]; !ok || n.Name == tc.Name {
			return "", fmt.Errorf("toolchain %s is the newest nightly for %s", name, tc.Triple)
		}
		return filepath.Join(h.RustupDir(), "toolchains", name), nil
	}
	return "", fmt.Errorf("toolchain %s is not installed", name)
}

func rustupFindings(ctx context.Context, h *sys.Host, of *OpenFiles, ofErr error) []finding.Finding {
	if !h.Has("rustup") {
		return nil
	}
	list, overrides, err := readRustup(ctx, h)
	if err != nil {
		return nil
	}
	newest := newestNightlyByTriple(list)
	var out []finding.Finding
	for _, tc := range list {
		if tc.Date == "" || tc.Pinned || overrides[tc.Name] {
			continue
		}
		n, ok := newest[tc.Triple]
		if !ok || n.Name == tc.Name {
			continue
		}
		p := filepath.Join(h.RustupDir(), "toolchains", tc.Name)
		if st, err := os.Lstat(p); err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			continue
		}
		size := h.DirSize(p)
		if size < cacheMinBytes {
			continue
		}
		f := finding.Finding{
			ID:        finding.NewID(finding.Cache, "rustup:"+tc.Name),
			Kind:      finding.Cache,
			Title:     "Old Rust toolchain (" + tc.Name + ")",
			Reason:    fmt.Sprintf("superseded by %s, not default or overridden", n.Name),
			Target:    tc.Name,
			Bytes:     size,
			Status:    finding.Cleanable,
			Action:    finding.RustupUninstall,
			Signature: "cache:rustup-nightly",
		}
		if held, pid := holds(of, ofErr, p); held {
			f.Status, f.Reason = finding.InUse, inUseReason(pid, ofErr)
		}
		out = append(out, f)
	}
	return out
}
