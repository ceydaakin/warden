package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/ceydaakin/warden/internal/detect"
	"github.com/ceydaakin/warden/internal/finding"
)

func (a *App) scan(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print the report as JSON")
	fast := fs.Bool("fast", false, "skip folder sizes, git and open-file checks")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*asJSON {
		fmt.Fprintln(a.Out, "Scanning (folder sizes can take a minute)...")
	}
	var rep detect.Report
	if *fast {
		rep = detect.Scan(ctx, a.H, detect.Fast, a.Roots)
	} else {
		rep = a.deepScan(ctx)
	}
	if *asJSON {
		return json.NewEncoder(a.Out).Encode(rep)
	}
	numbered := PrintReport(a.Out, rep)
	if len(numbered) == 0 || !a.IsTTY {
		return nil
	}
	fmt.Fprintf(a.Out, "\nPick items to clean (e.g. 1,3-5 · a = all, %s · Enter = none): ", finding.HumanBytes(sumBytes(numbered)))
	line, _ := a.In.ReadString('\n')
	picked, err := ParsePick(strings.TrimSpace(line), len(numbered))
	if err != nil {
		return err
	}
	if len(picked) == 0 {
		fmt.Fprintln(a.Out, "Nothing cleaned.")
		return nil
	}
	chosen := make([]finding.Finding, 0, len(picked))
	for _, i := range picked {
		chosen = append(chosen, numbered[i-1])
	}
	fmt.Fprintf(a.Out, "Clean %d items (%s)? [y/N] ", len(chosen), finding.HumanBytes(sumBytes(chosen)))
	ans, _ := a.In.ReadString('\n')
	if ans = strings.ToLower(strings.TrimSpace(ans)); ans != "y" && ans != "yes" {
		fmt.Fprintln(a.Out, "Nothing cleaned.")
		return nil
	}
	return a.clean(ctx, chosen, false)
}

// PrintReport prints health and findings and returns the cleanable findings
// in the order they were numbered (1-based on screen).
func PrintReport(w io.Writer, rep detect.Report) []finding.Finding {
	h := rep.Health
	fmt.Fprintf(w, "\nwarden · load %.1f (%d cores) · swap %.1f/%.1f GB · %s free · %d processes\n",
		h.Load1, h.CPUs, h.SwapUsedMB/1024, h.SwapTotalMB/1024, finding.HumanBytes(int64(h.DiskFree)), h.Processes)
	for _, warn := range h.Warnings {
		fmt.Fprintln(w, "  ! "+warn)
	}
	for _, n := range rep.Notes {
		fmt.Fprintln(w, "  · "+n)
	}
	var numbered []finding.Finding
	section := func(title string, st finding.Status, number bool) {
		first := true
		for _, f := range rep.Findings {
			if f.Status != st {
				continue
			}
			if first {
				fmt.Fprintf(w, "\n%s\n", title)
				first = false
			}
			idx := "  "
			if number {
				numbered = append(numbered, f)
				idx = strconv.Itoa(len(numbered))
			}
			size := ""
			if f.Bytes > 0 {
				size = finding.HumanBytes(f.Bytes)
			}
			fmt.Fprintf(w, "  %3s  %9s  %s\n", idx, size, f.Title)
			tail := ""
			if number {
				tail = " → " + actionLabel(f.Action)
			}
			fmt.Fprintf(w, "                  %s%s\n", f.Reason, tail)
		}
	}
	section("Can be cleaned", finding.Cleanable, true)
	section("In use (left alone)", finding.InUse, false)
	section("Kept", finding.Keep, false)
	if len(rep.Findings) == 0 {
		fmt.Fprintln(w, "\nNothing to clean. All good.")
	}
	return numbered
}

func actionLabel(a finding.Action) string {
	switch a {
	case finding.Delete:
		return "delete (rebuilds itself)"
	case finding.Trash:
		return "move to Trash"
	case finding.Kill:
		return "stop process"
	case finding.DockerStop:
		return "stop container"
	case finding.DockerImagePrune:
		return "prune unused Docker images"
	case finding.DockerBuilderPrune:
		return "prune Docker build cache"
	case finding.SimRuntimeDelete:
		return "delete old simulator runtime"
	case finding.RustupUninstall:
		return "uninstall old Rust toolchain"
	case finding.WorktreeRemove:
		return "remove worktree (branch kept)"
	}
	return string(a)
}

// ParsePick reads "1,3-5", "a" or "" against n numbered items.
func ParsePick(s string, n int) ([]int, error) {
	if s == "" {
		return nil, nil
	}
	if s == "a" || s == "all" {
		all := make([]int, n)
		for i := range all {
			all[i] = i + 1
		}
		return all, nil
	}
	seen := map[int]bool{}
	var out []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(strings.TrimSpace(lo))
		if err != nil {
			return nil, fmt.Errorf("%q is not a number", part)
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(strings.TrimSpace(hi)); err != nil {
				return nil, fmt.Errorf("%q is not a range", part)
			}
		}
		if a < 1 || b > n || a > b {
			return nil, fmt.Errorf("%q is outside 1-%d", part, n)
		}
		for i := a; i <= b; i++ {
			if !seen[i] {
				seen[i] = true
				out = append(out, i)
			}
		}
	}
	return out, nil
}
