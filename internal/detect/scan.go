// Package detect finds what can be cleaned and what is in use. It never
// changes anything.
package detect

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ceydaakin/warden/internal/finding"
	"github.com/ceydaakin/warden/internal/sys"
)

type Mode string

const (
	// Fast: ps, sysctl, docker ps. Well under a second; safe every few minutes.
	Fast Mode = "fast"
	// Deep: also walks folders for sizes and runs lsof and git.
	Deep Mode = "deep"
)

type Report struct {
	Time     time.Time         `json:"time"`
	Mode     Mode              `json:"mode"`
	Health   Health            `json:"health"`
	Findings []finding.Finding `json:"findings"`
	Notes    []string          `json:"notes,omitempty"`
}

// Roots are the folders searched for git worktrees: $WARDEN_ROOTS
// (colon-separated) or ~/GitHub, ~/Developer, ~/src, ~/code if they exist.
func Roots(h *sys.Host) []string {
	if env := os.Getenv("WARDEN_ROOTS"); env != "" {
		return strings.Split(env, ":")
	}
	var roots []string
	for _, r := range []string{"GitHub", "Developer", "src", "code", "projects"} {
		p := filepath.Join(h.Home, r)
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			roots = append(roots, p)
		}
	}
	return roots
}

func Scan(ctx context.Context, h *sys.Host, mode Mode, roots []string) Report {
	rep := Report{Time: h.Now(), Mode: mode}
	psOut, err := h.Run.Run(ctx, "ps", psArgs...)
	if err != nil {
		rep.Notes = append(rep.Notes, "ps failed: "+err.Error())
	}
	procs := parsePS(psOut)
	rep.Health = readHealth(ctx, h, len(procs))
	pf := processFindings(procs, h.UID)
	enrichProcesses(ctx, h, procs, pf)
	rep.Findings = append(rep.Findings, pf...)

	if h.Has("docker") {
		if out, err := h.Run.Run(ctx, "docker", dockerPSArgs...); err == nil {
			rep.Findings = append(rep.Findings, containerFindings(out, h.Now())...)
		} else {
			rep.Notes = append(rep.Notes, "docker is not running, containers skipped")
		}
	}

	if mode == Deep {
		of, ofErr := ReadOpenFiles(ctx, h)
		if ofErr != nil {
			rep.Notes = append(rep.Notes, "could not list open files; folders are kept, not offered")
		}
		var mu sync.Mutex
		var wg sync.WaitGroup
		add := func(fs []finding.Finding) {
			mu.Lock()
			rep.Findings = append(rep.Findings, fs...)
			mu.Unlock()
		}
		wg.Add(7)
		go func() { defer wg.Done(); add(scratchFindings(h, of, ofErr)) }()
		go func() {
			defer wg.Done()
			wts := worktreeFindings(ctx, h, roots, of, ofErr)
			add(wts)
			skip := map[string]bool{}
			for _, w := range wts {
				if w.Status == finding.Cleanable {
					skip[w.Target] = true
					if rp, err := filepath.EvalSymlinks(w.Target); err == nil {
						skip[rp] = true
					}
				}
			}
			add(depFindings(ctx, h, roots, skip, of, ofErr))
		}()
		go func() { defer wg.Done(); add(cacheFindings(h, of, ofErr)) }()
		go func() { defer wg.Done(); add(tempCacheFindings(h, procs, of, ofErr)) }()
		go func() { defer wg.Done(); add(dockerPruneFindings(ctx, h)) }()
		go func() { defer wg.Done(); add(simulatorFindings(ctx, h, of, ofErr)) }()
		go func() { defer wg.Done(); add(rustupFindings(ctx, h, of, ofErr)) }()
		wg.Wait()
	}
	Sort(rep.Findings)
	return rep
}

// Sort puts cleanable items first, largest first, then in-use, then kept.
func Sort(fs []finding.Finding) {
	rank := map[finding.Status]int{finding.Cleanable: 0, finding.InUse: 1, finding.Keep: 2}
	sort.SliceStable(fs, func(i, j int) bool {
		if rank[fs[i].Status] != rank[fs[j].Status] {
			return rank[fs[i].Status] < rank[fs[j].Status]
		}
		return fs[i].Bytes > fs[j].Bytes
	})
}
