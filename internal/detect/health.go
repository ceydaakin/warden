package detect

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/ceydaakin/warden/internal/finding"
	"github.com/ceydaakin/warden/internal/sys"
)

type Health struct {
	Load1       float64  `json:"load1"`
	Load5       float64  `json:"load5"`
	CPUs        int      `json:"cpus"`
	SwapUsedMB  float64  `json:"swap_used_mb"`
	SwapTotalMB float64  `json:"swap_total_mb"`
	DiskFree    uint64   `json:"disk_free"`
	DiskTotal   uint64   `json:"disk_total"`
	Processes   int      `json:"processes"`
	Warnings    []string `json:"warnings"`
	// Alerts are stable codes ("load", "swap", "disk") for the same warnings;
	// the text carries live numbers, so it cannot be a notification key.
	Alerts []string `json:"alerts"`
}

// Thresholds behind the warnings. Load above 2x cores and swap above 80%
// matched the 2026-12-04 slowdown (load 254 on 12 cores, 9.9 of 11 GB swap).
const (
	loadPerCPUWarn  = 2.0
	swapRatioWarn   = 0.8
	swapMinWarnMB   = 2048
	diskFreeRatioLo = 0.10
)

func readHealth(ctx context.Context, h *sys.Host, procCount int) Health {
	hl := Health{Processes: procCount}
	if out, err := h.Run.Run(ctx, "sysctl", "-n", "vm.loadavg"); err == nil {
		hl.Load1, hl.Load5 = parseLoadAvg(string(out))
	}
	if out, err := h.Run.Run(ctx, "sysctl", "-n", "hw.ncpu"); err == nil {
		hl.CPUs, _ = strconv.Atoi(strings.TrimSpace(string(out)))
	}
	if out, err := h.Run.Run(ctx, "sysctl", "-n", "vm.swapusage"); err == nil {
		hl.SwapTotalMB, hl.SwapUsedMB = parseSwap(string(out))
	}
	if free, total, err := h.Disk(); err == nil {
		hl.DiskFree, hl.DiskTotal = free, total
	}
	hl.Alerts, hl.Warnings = healthWarnings(hl)
	return hl
}

func healthWarnings(hl Health) (codes, text []string) {
	add := func(code, t string) {
		codes = append(codes, code)
		text = append(text, t)
	}
	if hl.CPUs > 0 && hl.Load1 > loadPerCPUWarn*float64(hl.CPUs) {
		add("load", fmt.Sprintf("load %.0f on %d cores", hl.Load1, hl.CPUs))
	}
	if hl.SwapTotalMB > 0 && hl.SwapUsedMB >= swapMinWarnMB && hl.SwapUsedMB/hl.SwapTotalMB > swapRatioWarn {
		add("swap", fmt.Sprintf("swap %.1f of %.1f GB used, a restart clears it", hl.SwapUsedMB/1024, hl.SwapTotalMB/1024))
	}
	if hl.DiskTotal > 0 && float64(hl.DiskFree)/float64(hl.DiskTotal) < diskFreeRatioLo {
		add("disk", fmt.Sprintf("disk almost full: %s free", finding.HumanBytes(int64(hl.DiskFree))))
	}
	return codes, text
}

// parseLoadAvg reads sysctl vm.loadavg output: "{ 4.27 2.61 2.22 }".
func parseLoadAvg(s string) (l1, l5 float64) {
	f := strings.Fields(strings.Trim(strings.TrimSpace(s), "{}"))
	if len(f) >= 2 {
		l1, _ = strconv.ParseFloat(f[0], 64)
		l5, _ = strconv.ParseFloat(f[1], 64)
	}
	return
}

// parseSwap reads "total = 11264.00M  used = 9935.38M  free = 1328.62M  (encrypted)".
func parseSwap(s string) (totalMB, usedMB float64) {
	f := strings.Fields(s)
	for i := 0; i+2 < len(f); i++ {
		if f[i+1] != "=" {
			continue
		}
		switch f[i] {
		case "total":
			totalMB = parseMB(f[i+2])
		case "used":
			usedMB = parseMB(f[i+2])
		}
	}
	return
}

func parseMB(v string) float64 {
	mult := 1.0
	switch {
	case strings.HasSuffix(v, "G"):
		mult, v = 1024, strings.TrimSuffix(v, "G")
	case strings.HasSuffix(v, "M"):
		v = strings.TrimSuffix(v, "M")
	case strings.HasSuffix(v, "K"):
		mult, v = 1.0/1024, strings.TrimSuffix(v, "K")
	}
	n, _ := strconv.ParseFloat(v, 64)
	return n * mult
}
