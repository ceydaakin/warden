// Package finding is the shared model: one thing warden noticed, why, and
// what cleaning it would do.
package finding

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
)

type Kind string

const (
	Process   Kind = "process"
	Container Kind = "container"
	Scratch   Kind = "scratch"
	Worktree  Kind = "worktree"
	Cache     Kind = "cache"
)

type Status string

const (
	// Cleanable: the user may pick it.
	Cleanable Status = "cleanable"
	// InUse: a running process holds it; shown so the user knows why it stays.
	InUse Status = "in_use"
	// Keep: shown for context (e.g. unpushed commits), never cleaned.
	Keep Status = "keep"
)

type Action string

const (
	Delete             Action = "delete"               // permanent; only for caches and temp that regenerate
	Trash              Action = "trash"                // recoverable from the Trash
	Kill               Action = "kill"                 // SIGTERM
	DockerStop         Action = "docker_stop"          // stop, never remove
	DockerImagePrune   Action = "docker_image_prune"   // prune unused Docker images
	DockerBuilderPrune Action = "docker_builder_prune" // prune reclaimable Docker build cache
	SimRuntimeDelete   Action = "sim_runtime_delete"   // delete superseded Xcode simulator runtime
	RustupUninstall    Action = "rustup_uninstall"     // uninstall old unused Rust nightly toolchain
	WorktreeRemove     Action = "worktree_remove"      // backup uncommitted work, then git worktree remove
)

type Finding struct {
	ID     string `json:"id"`
	Kind   Kind   `json:"kind"`
	Title  string `json:"title"`
	Reason string `json:"reason"`
	Target string `json:"target"` // path, container name, or pid
	PID    int    `json:"pid,omitempty"`
	// Args pins a process to its command line so a reused PID is never killed.
	Args   string `json:"args,omitempty"`
	Bytes  int64  `json:"bytes"`
	Status Status `json:"status"`
	Action Action `json:"action"`
	// Signature groups recurring findings (e.g. "process:firebase emulators").
	Signature string `json:"signature"`
}

// NewID gives a short id that stays the same across scans for the same target.
func NewID(k Kind, target string) string {
	sum := sha1.Sum([]byte(string(k) + "\x00" + target))
	return hex.EncodeToString(sum[:])[:8]
}

// HumanBytes formats a byte count like "31.2 GB".
func HumanBytes(n int64) string {
	const unit = 1000
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "kMGTPE"[exp])
}
