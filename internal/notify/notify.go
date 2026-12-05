// Package notify shows a macOS notification.
package notify

import (
	"context"

	"github.com/ceydaakin/warden/internal/sys"
)

// Send passes the text as an osascript argument, never inside the script, so
// a path or container name cannot change what the script does.
func Send(ctx context.Context, r sys.Runner, title, body string) error {
	_, err := r.Run(ctx, "osascript",
		"-e", "on run argv",
		"-e", "display notification (item 2 of argv) with title (item 1 of argv)",
		"-e", "end run",
		title, body)
	return err
}
