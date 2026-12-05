package detect

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/ceydaakin/warden/internal/finding"
	"github.com/ceydaakin/warden/internal/sys"
)

// descendants returns pid and every process below it.
func descendants(procs []proc, pid int) []int {
	children := map[int][]int{}
	for _, p := range procs {
		children[p.PPID] = append(children[p.PPID], p.PID)
	}
	tree := []int{pid}
	for i := 0; i < len(tree); i++ {
		tree = append(tree, children[tree[i]]...)
	}
	return tree
}

func treeRSSKB(procs []proc, tree []int) int64 {
	in := map[int]bool{}
	for _, p := range tree {
		in[p] = true
	}
	var kb int64
	for _, p := range procs {
		if in[p.PID] {
			kb += p.RSSKB
		}
	}
	return kb
}

// liveClients counts processes outside the tree connected to a port the tree
// listens on. An "orphaned" emulator that a test still talks to is in use.
// On 2026-12-05 the orphaned Firebase emulator was serving a Maestro run.
func liveClients(ctx context.Context, h *sys.Host, tree []int) (n, example int) {
	pids := make([]string, len(tree))
	in := map[int]bool{}
	for i, p := range tree {
		pids[i] = strconv.Itoa(p)
		in[p] = true
	}
	out, _ := h.Run.Run(ctx, "lsof", "-a", "-n", "-P", "-p", strings.Join(pids, ","), "-i", "TCP", "-s", "TCP:LISTEN", "-Fn")
	ports := listenPorts(out)
	if len(ports) == 0 {
		return 0, 0
	}
	out, _ = h.Run.Run(ctx, "lsof", "-n", "-P", "-i", "TCP:"+strings.Join(ports, ","), "-s", "TCP:ESTABLISHED", "-Fp")
	seen := map[int]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.HasPrefix(line, "p") {
			continue
		}
		pid, err := strconv.Atoi(line[1:])
		if err != nil || in[pid] || seen[pid] {
			continue
		}
		seen[pid] = true
		if example == 0 {
			example = pid
		}
	}
	return len(seen), example
}

// listenPorts reads lsof -Fn names like "127.0.0.1:8080" or "[::1]:4400".
func listenPorts(out []byte) []string {
	seen := map[string]bool{}
	var ports []string
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.HasPrefix(line, "n") {
			continue
		}
		i := strings.LastIndex(line, ":")
		if i < 0 {
			continue
		}
		port := line[i+1:]
		if _, err := strconv.Atoi(port); err != nil || seen[port] {
			continue
		}
		seen[port] = true
		ports = append(ports, port)
	}
	return ports
}

// enrichProcesses adds the whole tree's RAM and marks processes that still
// serve someone as in use.
func enrichProcesses(ctx context.Context, h *sys.Host, procs []proc, fs []finding.Finding) {
	for i := range fs {
		if fs[i].Kind != finding.Process {
			continue
		}
		tree := descendants(procs, fs[i].PID)
		fs[i].Bytes = treeRSSKB(procs, tree) * 1024
		if n, ex := liveClients(ctx, h, tree); n > 0 {
			fs[i].Status = finding.InUse
			who := fmt.Sprintf("%d other processes are", n)
			if n == 1 {
				who = "another process is"
			}
			fs[i].Reason = fmt.Sprintf("%s connected to it (e.g. pid %d)", who, ex)
		}
	}
}
