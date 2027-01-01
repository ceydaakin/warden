package detect

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/ceydaakin/warden/internal/finding"
	"github.com/ceydaakin/warden/internal/sys"
)

var dockerDFArgs = []string{"system", "df", "--format", "{{json .}}"}

type dockerDFRow struct {
	Type        string `json:"Type"`
	Size        string `json:"Size"`
	Reclaimable string `json:"Reclaimable"`
}

// CheckDockerLocal refuses a Docker endpoint that is not a socket on this Mac:
// with a remote context or DOCKER_HOST a prune would clean another machine.
func CheckDockerLocal(ctx context.Context, h *sys.Host) error {
	out, err := h.Run.Run(ctx, "docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
	if err != nil {
		return fmt.Errorf("could not read the docker endpoint: %w", err)
	}
	if ep := strings.TrimSpace(string(out)); !strings.HasPrefix(ep, "unix://") {
		return fmt.Errorf("docker endpoint %q is not on this Mac", ep)
	}
	return nil
}

// dockerPruneFindings checks `docker system df` for reclaimable unused images
// and build cache (>= 100 MiB). Volumes and containers are never offered here.
func dockerPruneFindings(ctx context.Context, h *sys.Host) []finding.Finding {
	if !h.Has("docker") || CheckDockerLocal(ctx, h) != nil {
		return nil
	}
	out, err := h.Run.Run(ctx, "docker", dockerDFArgs...)
	if err != nil {
		return nil
	}
	var res []finding.Finding
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var row dockerDFRow
		if json.Unmarshal([]byte(line), &row) != nil {
			continue
		}
		bytes := parseDockerSize(row.Reclaimable)
		if bytes < cacheMinBytes {
			continue
		}
		switch row.Type {
		case "Images":
			res = append(res, finding.Finding{
				ID:        finding.NewID(finding.Cache, "docker:images"),
				Kind:      finding.Cache,
				Title:     "Unused Docker images",
				Reason:    "images not used by any container; locally built ones must be rebuilt, not pulled",
				Target:    "docker:images",
				Bytes:     bytes,
				Status:    finding.Cleanable,
				Action:    finding.DockerImagePrune,
				Signature: "cache:docker-images",
			})
		case "Build Cache":
			res = append(res, finding.Finding{
				ID:        finding.NewID(finding.Cache, "docker:build-cache"),
				Kind:      finding.Cache,
				Title:     "Docker build cache",
				Reason:    "rebuilt automatically on the next docker build",
				Target:    "docker:build-cache",
				Bytes:     bytes,
				Status:    finding.Cleanable,
				Action:    finding.DockerBuilderPrune,
				Signature: "cache:docker-build-cache",
			})
		}
	}
	return res
}

// parseDockerSize parses Docker's Reclaimable field (e.g. "10.39GB (55%)" or "0B").
func parseDockerSize(s string) int64 {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return 0
	}
	tok := fields[0]
	i := 0
	for i < len(tok) && ((tok[i] >= '0' && tok[i] <= '9') || tok[i] == '.') {
		i++
	}
	if i == 0 {
		return 0
	}
	val, err := strconv.ParseFloat(tok[:i], 64)
	if err != nil || val <= 0 || math.IsNaN(val) || math.IsInf(val, 0) {
		return 0
	}
	var mult float64
	switch tok[i:] {
	case "B", "":
		mult = 1
	case "kB", "KB":
		mult = 1e3
	case "MB":
		mult = 1e6
	case "GB":
		mult = 1e9
	case "TB":
		mult = 1e12
	case "KiB":
		mult = 1 << 10
	case "MiB":
		mult = 1 << 20
	case "GiB":
		mult = 1 << 30
	case "TiB":
		mult = 1 << 40
	default:
		return 0
	}
	return int64(math.Round(val * mult))
}
