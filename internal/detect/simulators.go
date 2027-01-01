package detect

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/ceydaakin/warden/internal/finding"
	"github.com/ceydaakin/warden/internal/sys"
)

var simUUIDRe = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)

type simRuntime struct {
	Identifier         string `json:"identifier"`
	PlatformIdentifier string `json:"platformIdentifier"`
	RuntimeIdentifier  string `json:"runtimeIdentifier"`
	Version            string `json:"version"`
	Build              string `json:"build"`
	MountPath          string `json:"mountPath"`
	SizeBytes          int64  `json:"sizeBytes"`
	State              string `json:"state"`
	Deletable          bool   `json:"deletable"`
}

type simBootedDevices struct {
	Devices map[string][]struct {
		UDID  string `json:"udid"`
		State string `json:"state"`
	} `json:"devices"`
}

func readSimulators(ctx context.Context, h *sys.Host) (map[string]simRuntime, map[string]bool, error) {
	out, err := h.Run.Run(ctx, "xcrun", "simctl", "runtime", "list", "-j")
	if err != nil {
		return nil, nil, err
	}
	runtimes := map[string]simRuntime{}
	if err := json.Unmarshal(out, &runtimes); err != nil {
		return nil, nil, err
	}
	for k, rt := range runtimes {
		if rt.Identifier == "" {
			rt.Identifier = k
			runtimes[k] = rt
		}
	}
	bootOut, err := h.Run.Run(ctx, "xcrun", "simctl", "list", "devices", "booted", "-j")
	if err != nil {
		return nil, nil, err
	}
	var booted simBootedDevices
	if err := json.Unmarshal(bootOut, &booted); err != nil {
		return nil, nil, err
	}
	bootedRuntimes := map[string]bool{}
	for rtID, devs := range booted.Devices {
		if len(devs) > 0 {
			bootedRuntimes[rtID] = true
		}
	}
	return runtimes, bootedRuntimes, nil
}

// CompareDottedVersion compares dotted version strings numerically ("27.10" > "27.2").
func CompareDottedVersion(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		sa, sb := "0", "0"
		if i < len(pa) {
			sa = pa[i]
		}
		if i < len(pb) {
			sb = pb[i]
		}
		na, ea := strconv.Atoi(sa)
		nb, eb := strconv.Atoi(sb)
		if ea == nil && eb == nil {
			if na != nb {
				if na < nb {
					return -1
				}
				return 1
			}
			continue
		}
		if sa != sb {
			if sa < sb {
				return -1
			}
			return 1
		}
	}
	return 0
}

func newestByPlatform(runtimes map[string]simRuntime) map[string]simRuntime {
	byPlat := map[string][]simRuntime{}
	for _, rt := range runtimes {
		if rt.State != "Ready" || !rt.Deletable {
			continue
		}
		byPlat[rt.PlatformIdentifier] = append(byPlat[rt.PlatformIdentifier], rt)
	}
	newest := map[string]simRuntime{}
	for plat, list := range byPlat {
		sort.Slice(list, func(i, j int) bool {
			if c := CompareDottedVersion(list[i].Version, list[j].Version); c != 0 {
				return c > 0
			}
			if list[i].Build != list[j].Build {
				return list[i].Build > list[j].Build
			}
			return list[i].Identifier > list[j].Identifier
		})
		newest[plat] = list[0]
	}
	return newest
}

func platformDisplayName(platID string) string {
	switch platID {
	case "com.apple.platform.iphonesimulator":
		return "iOS"
	case "com.apple.platform.appletvsimulator":
		return "tvOS"
	case "com.apple.platform.watchsimulator":
		return "watchOS"
	case "com.apple.platform.xrsimulator":
		return "visionOS"
	default:
		if i := strings.LastIndex(platID, "."); i >= 0 && i+1 < len(platID) {
			return platID[i+1:]
		}
		return platID
	}
}

// CheckSimRuntimeDeletable re-verifies right before deletion that uuid is a
// valid, ready, deletable, superseded, unbooted Simulator runtime.
func CheckSimRuntimeDeletable(ctx context.Context, h *sys.Host, uuid string) (string, error) {
	if !simUUIDRe.MatchString(uuid) {
		return "", fmt.Errorf("invalid simulator runtime UUID %q", uuid)
	}
	runtimes, booted, err := readSimulators(ctx, h)
	if err != nil {
		return "", fmt.Errorf("could not list simulator runtimes: %w", err)
	}
	rt, ok := runtimes[uuid]
	if !ok {
		return "", fmt.Errorf("simulator runtime %s not found", uuid)
	}
	if rt.State != "Ready" || !rt.Deletable {
		return "", fmt.Errorf("simulator runtime %s is not deletable (state=%s)", uuid, rt.State)
	}
	newest := newestByPlatform(runtimes)
	if n, ok := newest[rt.PlatformIdentifier]; !ok || n.Identifier == rt.Identifier {
		return "", fmt.Errorf("simulator runtime %s (%s) is the newest for its platform", uuid, rt.Version)
	}
	if booted[rt.RuntimeIdentifier] {
		return "", fmt.Errorf("simulator runtime %s (%s) has a booted device", uuid, rt.Version)
	}
	return rt.MountPath, nil
}

func simulatorFindings(ctx context.Context, h *sys.Host, of *OpenFiles, ofErr error) []finding.Finding {
	if !h.Has("xcrun") {
		return nil
	}
	runtimes, booted, err := readSimulators(ctx, h)
	if err != nil {
		return nil
	}
	newest := newestByPlatform(runtimes)
	var out []finding.Finding
	for _, rt := range runtimes {
		if rt.State != "Ready" || !rt.Deletable || rt.SizeBytes < cacheMinBytes {
			continue
		}
		n, ok := newest[rt.PlatformIdentifier]
		if !ok || n.Identifier == rt.Identifier {
			continue
		}
		plat := platformDisplayName(rt.PlatformIdentifier)
		f := finding.Finding{
			ID:        finding.NewID(finding.Cache, "simruntime:"+rt.Identifier),
			Kind:      finding.Cache,
			Title:     fmt.Sprintf("Old %s Simulator (%s)", plat, rt.Version),
			Reason:    fmt.Sprintf("superseded by %s; re-downloadable in Xcode", n.Version),
			Target:    rt.Identifier,
			Bytes:     rt.SizeBytes,
			Status:    finding.Cleanable,
			Action:    finding.SimRuntimeDelete,
			Signature: "cache:simruntime:" + plat,
		}
		if booted[rt.RuntimeIdentifier] {
			f.Status = finding.InUse
			f.Reason = "a simulator device is currently booted with this runtime"
		} else if rt.MountPath != "" {
			if held, pid := holds(of, ofErr, rt.MountPath); held {
				f.Status, f.Reason = finding.InUse, inUseReason(pid, ofErr)
			}
		} else if ofErr != nil {
			f.Status, f.Reason = finding.InUse, inUseReason(0, ofErr)
		}
		out = append(out, f)
	}
	return out
}
