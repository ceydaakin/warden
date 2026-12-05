package detect

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/ceydaakin/warden/internal/finding"
)

// dockerPSArgs is the one docker call; each line is a JSON object.
var dockerPSArgs = []string{"ps", "--format", "{{json .}}"}

type dockerRow struct {
	ID        string `json:"ID"`
	Names     string `json:"Names"`
	Image     string `json:"Image"`
	CreatedAt string `json:"CreatedAt"`
}

// Only containers whose name says they are throwaway are offered. On
// 2026-11-28 three test Mongo containers had run for 29 h unnoticed.
var throwawayNameParts = []string{"test", "e2e", "tmp", "scratch"}

const containerMinAge = 24 * time.Hour

func containerFindings(out []byte, now time.Time) []finding.Finding {
	var res []finding.Finding
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var r dockerRow
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			continue
		}
		if !ThrowawayName(r.Names) {
			continue
		}
		created, err := parseDockerTime(r.CreatedAt)
		if err != nil {
			continue
		}
		age := now.Sub(created)
		if age < containerMinAge {
			continue
		}
		res = append(res, finding.Finding{
			ID:        finding.NewID(finding.Container, r.Names),
			Kind:      finding.Container,
			Title:     "Container " + r.Names,
			Reason:    fmt.Sprintf("test container running for %s (%s); stop only, not removed", humanAge(age), r.Image),
			Target:    r.Names,
			Status:    finding.Cleanable,
			Action:    finding.DockerStop,
			Signature: "container:" + r.Names,
		})
	}
	return res
}

// ThrowawayName reports whether a container name marks it as disposable.
func ThrowawayName(name string) bool {
	n := strings.ToLower(name)
	for _, p := range throwawayNameParts {
		if strings.Contains(n, p) {
			return true
		}
	}
	return false
}

// parseDockerTime reads docker's CreatedAt, e.g. "2026-12-02 10:00:00 +0300 +03".
func parseDockerTime(s string) (time.Time, error) {
	f := strings.Fields(s)
	if len(f) < 3 {
		return time.Time{}, fmt.Errorf("unexpected CreatedAt %q", s)
	}
	return time.Parse("2006-01-02 15:04:05 -0700", strings.Join(f[:3], " "))
}
