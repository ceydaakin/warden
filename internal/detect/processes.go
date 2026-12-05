package detect

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ceydaakin/warden/internal/finding"
)

type proc struct {
	PID, PPID, UID int
	Age            time.Duration
	RSSKB          int64
	Args           string
}

// psArgs is the one ps call warden makes; parsePS reads exactly this shape.
var psArgs = []string{"-Ao", "pid=,ppid=,uid=,etime=,rss=,args="}

// devPattern names a dev tool that is easy to leave running. Matching is by
// plain substring of the command line (allowlist: nothing else is offered).
type devPattern struct{ Name, Match string }

var devPatterns = []devPattern{
	{"Firebase emulator", "firebase emulators:start"},
	{"Expo dev server", "expo start"},
	{"Metro bundler", "react-native start"},
	{"Vite dev server", "node_modules/.bin/vite"},
	{"Next.js dev server", "next dev"},
	{"webpack dev server", "webpack serve"},
	{"tsx script", "/tsx/dist/"},
	{"nodemon", "nodemon"},
	{"ts-node script", "ts-node"},
	{"llama.cpp server", "llama-server"},
	{"Storybook", "storybook dev"},
	{"Jest watcher", "jest --watch"},
	{"Vitest watcher", "vitest"},
	{"Maestro test", "maestro.cli"},
}

// Ages behind the process rules: an orphan (parent gone) dev server older than
// an hour is almost always left over; one with a live parent gets two days,
// since a long-running dev server in an open terminal is normal.
const (
	orphanMinAge   = time.Hour
	attachedMinAge = 48 * time.Hour
)

func processFindings(procs []proc, uid int) []finding.Finding {
	var out []finding.Finding
	for _, p := range procs {
		if p.UID != uid {
			continue
		}
		pat, ok := matchDev(p.Args)
		if !ok {
			continue
		}
		orphan := p.PPID == 1
		var reason string
		switch {
		case orphan && p.Age >= orphanMinAge:
			reason = fmt.Sprintf("orphaned (its parent exited), running %s", humanAge(p.Age))
		case !orphan && p.Age >= attachedMinAge:
			reason = fmt.Sprintf("running for %s", humanAge(p.Age))
		default:
			continue
		}
		out = append(out, finding.Finding{
			ID:        finding.NewID(finding.Process, strconv.Itoa(p.PID)+" "+p.Args),
			Kind:      finding.Process,
			Title:     fmt.Sprintf("%s (pid %d)", pat.Name, p.PID),
			Reason:    reason,
			Target:    strconv.Itoa(p.PID),
			PID:       p.PID,
			Args:      p.Args,
			Bytes:     p.RSSKB * 1024,
			Status:    finding.Cleanable,
			Action:    finding.Kill,
			Signature: "process:" + pat.Name,
		})
	}
	return out
}

func matchDev(args string) (devPattern, bool) {
	for _, p := range devPatterns {
		if strings.Contains(args, p.Match) {
			return p, true
		}
	}
	return devPattern{}, false
}

func parsePS(out []byte) []proc {
	var procs []proc
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 6 {
			continue
		}
		pid, e1 := strconv.Atoi(f[0])
		ppid, e2 := strconv.Atoi(f[1])
		uid, e3 := strconv.Atoi(f[2])
		age, ok := parseEtime(f[3])
		rss, e4 := strconv.ParseInt(f[4], 10, 64)
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil || !ok {
			continue
		}
		procs = append(procs, proc{pid, ppid, uid, age, rss, strings.Join(f[5:], " ")})
	}
	return procs
}

// parseEtime reads ps etime: [[dd-]hh:]mm:ss.
func parseEtime(s string) (time.Duration, bool) {
	var days int
	if d, rest, ok := strings.Cut(s, "-"); ok {
		n, err := strconv.Atoi(d)
		if err != nil {
			return 0, false
		}
		days, s = n, rest
	}
	parts := strings.Split(s, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, false
	}
	var secs int
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return 0, false
		}
		secs = secs*60 + n
	}
	return time.Duration(days)*24*time.Hour + time.Duration(secs)*time.Second, true
}

func humanAge(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	case d >= time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
}
