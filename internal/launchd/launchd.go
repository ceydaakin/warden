// Package launchd installs the background watcher as a user LaunchAgent.
package launchd

import (
	"context"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ceydaakin/warden/internal/sys"
)

const Label = "io.github.ceydaakin.warden"

// Interval between fast checks. A fast check is ps + sysctl + docker ps; the
// expensive folder scan runs at most daily (see cli watch).
const IntervalSeconds = 900

func PlistPath(home string) string {
	return filepath.Join(home, "Library", "LaunchAgents", Label+".plist")
}

// Plist renders the agent. ProcessType=Background asks macOS to throttle the
// job's CPU and I/O (launchd.plist(5)); LowPriorityIO and Nice add to that.
func Plist(bin, logPath string) string {
	esc := func(s string) string {
		var b strings.Builder
		_ = xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>%s</string>
	<key>ProgramArguments</key>
	<array><string>%s</string><string>watch</string></array>
	<key>StartInterval</key><integer>%d</integer>
	<key>RunAtLoad</key><true/>
	<key>ProcessType</key><string>Background</string>
	<key>LowPriorityIO</key><true/>
	<key>Nice</key><integer>10</integer>
	<key>StandardOutPath</key><string>%s</string>
	<key>StandardErrorPath</key><string>%s</string>
</dict>
</plist>
`, Label, esc(bin), IntervalSeconds, esc(logPath), esc(logPath))
}

func domain(h *sys.Host) string { return "gui/" + strconv.Itoa(h.UID) }

func Install(ctx context.Context, h *sys.Host, bin, logPath string) error {
	p := PlistPath(h.Home)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(p, []byte(Plist(bin, logPath)), 0o644); err != nil {
		return err
	}
	_, _ = h.Run.Run(ctx, "launchctl", "bootout", domain(h)+"/"+Label) // fine if not loaded
	if _, err := h.Run.Run(ctx, "launchctl", "bootstrap", domain(h), p); err != nil {
		return fmt.Errorf("launchctl bootstrap: %w", err)
	}
	return nil
}

func Uninstall(ctx context.Context, h *sys.Host) error {
	_, _ = h.Run.Run(ctx, "launchctl", "bootout", domain(h)+"/"+Label)
	if err := os.Remove(PlistPath(h.Home)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func Loaded(ctx context.Context, h *sys.Host) bool {
	_, err := h.Run.Run(ctx, "launchctl", "print", domain(h)+"/"+Label)
	return err == nil
}
