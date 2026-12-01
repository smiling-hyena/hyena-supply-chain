package main

import "strings"

// processLineage is every process's parent, from every record that names one.
//
// execve names the parent of a process that ran a program. A process that only
// forked -- a shell's ( ... ) subshell, a daemon that never execs, a worker
// forked by a native module -- has no execve, so its pid stopped the lineage:
// its connect() and environment reads stayed unattributed.
// gVisor still names its parent three more ways, used in this order:
//
//   - clone: the sentry/clone event that created it, on the parent's context
//   - trace_context: the parentThreadGroupId every traced syscall carries
//   - hook: the ppid the Node hook writes beside each environment/code record
//
// A parent of 0 is a process whose parent is outside the sandbox (the probe's
// `docker exec`); it names nothing and is skipped.
type processLineage struct {
	parent map[int32]int32
	source map[int32]string
	name   map[int32]string
	cwd    map[int32]string
	// first is when the process was first seen: its clone, else its first record.
	first map[int32]string
}

const (
	lineageExecve       = "execve"
	lineageClone        = "clone"
	lineageTraceContext = "trace_context"
	lineageHook         = "hook"
)

func buildLineage(raw rawLogs, commands []execCommand) processLineage {
	l := processLineage{
		parent: map[int32]int32{},
		source: map[int32]string{},
		name:   map[int32]string{},
		cwd:    map[int32]string{},
		first:  map[int32]string{},
	}
	set := func(pid, ppid int32, source string) {
		if pid <= 0 || ppid <= 0 || pid == ppid {
			return
		}
		if _, known := l.parent[pid]; !known {
			l.parent[pid] = ppid
			l.source[pid] = source
		}
	}
	seen := func(pid int32, at string) {
		if pid <= 0 || at == "" {
			return
		}
		if first, ok := l.first[pid]; !ok || at < first {
			l.first[pid] = at
		}
	}
	for _, c := range commands {
		set(c.Pid, c.Ppid, lineageExecve)
	}
	for _, ev := range raw.Trace {
		if ev.Type != "sentry/clone" {
			continue
		}
		parent := ev.Data.ContextData.ThreadGroupId
		child := ev.Data.CreatedThreadGroupId
		if child == parent {
			continue // a new thread, not a new process
		}
		set(child, parent, lineageClone)
		seen(child, ev.Time)
		if _, ok := l.name[child]; !ok && ev.Data.ContextData.ProcessName != "" {
			l.name[child] = ev.Data.ContextData.ProcessName // a fork runs its parent's image
		}
		if _, ok := l.cwd[child]; !ok && ev.Data.ContextData.Cwd != "" {
			l.cwd[child] = ev.Data.ContextData.Cwd
		}
	}
	for _, ev := range raw.Trace {
		ctx := ev.Data.ContextData
		if ctx.ThreadGroupId <= 0 {
			continue
		}
		set(ctx.ThreadGroupId, ctx.ParentThreadGroupId, lineageTraceContext)
		seen(ctx.ThreadGroupId, ev.Time)
		if ctx.ProcessName != "" {
			l.name[ctx.ThreadGroupId] = ctx.ProcessName
		}
		if _, ok := l.cwd[ctx.ThreadGroupId]; !ok && ctx.Cwd != "" {
			l.cwd[ctx.ThreadGroupId] = ctx.Cwd
		}
	}
	for _, events := range [][]hookEvent{raw.EnvAccess, raw.CodeExec, raw.NetAccess} {
		for _, e := range events {
			set(int32(e.Pid), int32(e.Ppid), lineageHook)
			seen(int32(e.Pid), e.Time)
		}
	}
	return l
}

// execlessRoles names the processes `docker exec` started: the require probe,
// the package.json snapshot, the static scan. Their parent is outside the
// sandbox and they never execve inside it, so execRole cannot see them -- and
// before this, every process the probe spawned had no probe ancestor either.
// The instrument script each opened first is what it is running.
func execlessRoles(raw rawLogs) map[int32]string {
	scripts := map[string]string{
		"require-probe.js":         roleRequireProbe,
		"call-worker.cjs":          roleCallWorker,
		"snapshot-package-json.js": roleHarness,
		"static-scan.js":           roleHarness,
	}
	roles := map[int32]string{}
	for _, ev := range raw.Trace {
		ctx := ev.Data.ContextData
		if ev.Type != "syscall/open" || ctx.ParentThreadGroupId != 0 || ctx.ThreadGroupId <= 0 {
			continue
		}
		if _, decided := roles[ctx.ThreadGroupId]; decided {
			continue
		}
		name := ev.Data.Pathname
		if name == "" {
			name = ev.Data.FdPath
		}
		if !strings.HasPrefix(name, instrumentDirPrefix) {
			continue
		}
		if r, ok := scripts[strings.TrimPrefix(name, instrumentDirPrefix)]; ok {
			roles[ctx.ThreadGroupId] = r
		}
	}
	return roles
}

// networkActorPids is every process the run saw act: connect(), the senders of
// DNS queries and sinkholed requests, and the environment/code hooks.
func networkActorPids(raw rawLogs) []int32 {
	var pids []int32
	for _, ev := range raw.Trace {
		if ev.Type == "syscall/connect" {
			pids = append(pids, ev.Data.ContextData.ThreadGroupId)
		}
	}
	for _, d := range raw.DNS {
		pids = append(pids, d.Pid)
	}
	for _, n := range raw.Netsim {
		pids = append(pids, n.Pid)
	}
	for _, events := range [][]hookEvent{raw.EnvAccess, raw.CodeExec, raw.NetAccess} {
		for _, e := range events {
			pids = append(pids, int32(e.Pid))
		}
	}
	return pids
}

// forkEvent is a process the run saw act without ever running a program of its
// own. It carries what the lineage knows, so a reader can follow the process from
// its connect or environment read back to the process that forked it.
type forkEvent struct {
	Time          string `json:"time"`
	Pid           int32  `json:"pid"`
	Ppid          int32  `json:"ppid"`
	ProcessName   string `json:"process_name,omitempty"`
	Cwd           string `json:"cwd,omitempty"`
	LineageSource string `json:"lineage_source"`
}

// forkEvents lists the processes that acted -- a connect, a lookup, a request,
// an environment or code record -- and have no execve, with their parent. A fork
// that did nothing observable is left out: every node worker thread pool and
// shell pipeline would otherwise flood the timeline.
func forkEvents(l processLineage, commands []execCommand, actors []int32) []forkEvent {
	execed := map[int32]bool{}
	for _, c := range commands {
		execed[c.Pid] = true
	}
	listed := map[int32]bool{}
	var out []forkEvent
	for _, pid := range actors {
		if pid <= 0 || execed[pid] || listed[pid] {
			continue
		}
		ppid, ok := l.parent[pid]
		// Only gVisor's records say a process never ran a program: the hook
		// writes a ppid for every Node process, exec'd or not, and a run whose
		// trace was lost would list each of them as a fork.
		if !ok || (l.source[pid] != lineageClone && l.source[pid] != lineageTraceContext) {
			continue
		}
		listed[pid] = true
		out = append(out, forkEvent{
			Time: l.first[pid], Pid: pid, Ppid: ppid,
			ProcessName: l.name[pid], Cwd: l.cwd[pid], LineageSource: l.source[pid],
		})
	}
	return out
}
