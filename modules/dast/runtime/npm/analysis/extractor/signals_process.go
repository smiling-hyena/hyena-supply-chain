package main

import (
	"path"
	"sort"
	"strings"
)

var shellBasenames = map[string]bool{
	"sh": true, "bash": true, "dash": true, "ash": true, "zsh": true, "ksh": true,
}

var downloaderBasenames = map[string]bool{
	"curl": true, "wget": true, "certutil": true, "fetch": true, "nc": true, "ncat": true,
}

type execCommand struct {
	Time        string   `json:"time"`
	Pid         int32    `json:"pid"`
	Ppid        int32    `json:"ppid"`
	Pathname    string   `json:"pathname"`
	Argv        []string `json:"argv"`
	Cwd         string   `json:"cwd"`
	ProcessName string   `json:"process_name"`
	ExitResult  string   `json:"exit_result"`
	ExitErrorno string   `json:"exit_errorno"`
	// Paths a PATH search tried before Pathname, in order: see collapsePathSearch.
	TriedPaths []string `json:"tried_paths,omitempty"`
	// Filled by the extractor: see attribution.go.
	Owner   string `json:"owner,omitempty"`
	Trigger string `json:"trigger,omitempty"`
}

type processTreeNode struct {
	Pid      int32  `json:"pid"`
	Ppid     int32  `json:"ppid"`
	Depth    int    `json:"depth"`
	Pathname string `json:"pathname,omitempty"`
}

type processSignals struct {
	Commands              []execCommand `json:"commands"`
	ShellSpawns           []execCommand `json:"shell_spawns"`
	DownloaderInvocations []execCommand `json:"downloader_invocations"`
	DroppedThenExecuted   []droppedExec `json:"dropped_then_executed"`
	// Executed files that npm unpacked or a build tool produced -- a
	// dependency's prebuilt binary, a compiled addon. Kept apart from
	// dropped_then_executed, which is what nobody accounts for.
	BuildOutputsExecuted []droppedExec `json:"build_outputs_executed"`
	// A file curl/wget wrote that then ran, or `curl ... | sh`.
	DownloadThenExecute []execCommand `json:"download_then_execute"`
	// `npm publish` run by something other than the outermost npm install --
	// the self-propagation shape. A release script in package.json never runs
	// at install time, so an observed publish here is the package acting.
	NpmPublishInvocations   []execCommand     `json:"npm_publish_invocations"`
	ProcessTree             []processTreeNode `json:"process_tree"`
	HarnessCommandsExcluded int               `json:"harness_commands_excluded"`
	// Shells a dependency's own install script started. With a registry front the
	// dependency tree installs inside the target's `npm install`, and those
	// scripts are the dependencies', not the target's: kept here, out of
	// shell_spawns and the other derived lists above.
	DependencyShellSpawns       []execCommand `json:"dependency_shell_spawns"`
	DependencyLifecycleExcluded int           `json:"dependency_lifecycle_excluded"`
	KnownGaps                   []string      `json:"known_gaps"`
}

// isDependencyLifecycle is a dependency's install script. Before the registry
// front, dependencies installed in a separate mirror stage the adjudicator left
// out entirely; this keeps the same line inside one install. A dependency's
// process started while the probe calls the package stays counted.
func isDependencyLifecycle(c execCommand) bool {
	return c.Owner == ownerDependency && c.Trigger == triggerLifecycle
}

// PID 1 inside this sandbox is always sandbox/entrypoint.sh (its shebang-
// resolved shell interpreter at container start) and, later, the `exec sleep
// <n>` keepalive that replaces it -- see entrypoint.sh and isHarnessSyscall's
// matching sleep exemption. `npm install` and everything it or the package
// triggers always runs as a *child* of PID 1, never as PID 1 itself, so this
// can only ever exclude the harness's own launcher, the same guarantee
// isProbeArtifact/harnessCanaryPaths give signals_filesystem.go. Before this,
// entrypoint.sh's own initial shell (basename "sh") was indistinguishable
// from a package spawning a shell, and counted toward shell_spawns on every
// single run.
func isHarnessRootPid(c execCommand) bool { return c.Pid == 1 }

func execveCommands(raw rawLogs) []execCommand {
	var out []execCommand
	for _, ev := range raw.Trace {
		if ev.Type != "syscall/execve" {
			continue
		}
		if ev.Data.Exit == nil {
			continue // the paired /enter event -- see traceData.Exit's doc comment
		}
		d := ev.Data
		out = append(out, execCommand{
			Time:        ev.Time,
			Pid:         d.ContextData.ThreadGroupId,
			Ppid:        d.ContextData.ParentThreadGroupId,
			Pathname:    d.Pathname,
			Argv:        d.Argv,
			Cwd:         d.ContextData.Cwd,
			ProcessName: d.ContextData.ProcessName,
			ExitResult:  d.Exit.Result,
			ExitErrorno: d.Exit.Errorno,
		})
	}
	return collapsePathSearch(out)
}

// collapsePathSearch folds a PATH search into the one execution it is. execvp
// tries each PATH directory in turn, and every miss is an execve of the same
// argv from the same pid; only the last one runs. The misses cannot be told
// apart by result: gVisor's execve exit record carries no errno here -- tar's
// gzip can leave four attempts (/usr/local/sbin, /usr/local/bin,
// /usr/sbin, /usr/bin), every exit empty, and only /usr/bin/gzip exists. Once
// an execve succeeds the process is another program, so the same pid execing
// the same argv again is the search continuing. Each miss used to count as a
// shell or downloader run of its own. The earlier paths stay in TriedPaths.
func collapsePathSearch(commands []execCommand) []execCommand {
	out := make([]execCommand, 0, len(commands))
	last := map[int32]int{} // pid -> index in out of its latest exec
	for _, c := range commands {
		if i, ok := last[c.Pid]; ok && equalArgv(out[i].Argv, c.Argv) {
			prev := out[i]
			c.Time = prev.Time
			c.TriedPaths = append(append([]string{}, prev.TriedPaths...), prev.Pathname)
			out[i] = c
			continue
		}
		last[c.Pid] = len(out)
		out = append(out, c)
	}
	return out
}

func equalArgv(a, b []string) bool {
	if len(a) != len(b) || len(a) == 0 {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// shippedPaths turns tarball members into the suffixes an installed file ends with.
// npm strips the archive's single leading directory ("package/"), so
// "package/bin/tool.js" is installed as "<somewhere>/bin/tool.js".
func shippedPaths(members []string) map[string]bool {
	out := make(map[string]bool, len(members))
	for _, member := range members {
		name := strings.TrimSpace(member)
		if name == "" || strings.HasSuffix(name, "/") {
			continue
		}
		name = strings.TrimPrefix(name, "./")
		if i := strings.Index(name, "/"); i >= 0 {
			name = name[i+1:]
		}
		if name == "" {
			continue
		}
		out["/"+name] = true
	}
	return out
}

// shippedDirectories lists every directory above a shipped file, in the same "/tail" form as
// shippedPaths, so the fs-diff's folder entries (which the tarball index does not list) can be
// recognised as the package's own.
func shippedDirectories(members []string) map[string]bool {
	out := map[string]bool{}
	for name := range shippedPaths(members) {
		for i := len(name) - 1; i > 0; i-- {
			if name[i] == '/' {
				out[name[:i]] = true
			}
		}
	}
	return out
}

// isShipped reports whether this executed path is one of the tarball's own files.
// The match is on the tail because the install directory differs per run
// (/app/node_modules/<name>/...), and on a whole path segment so "/bin/tool.js"
// cannot match "/tmp/evil-bin/tool.js" written by the package.
func isShipped(pathname string, shipped map[string]bool) bool {
	if len(shipped) == 0 {
		return false
	}
	for i := 0; i < len(pathname); i++ {
		if pathname[i] == '/' && shipped[pathname[i:]] {
			return true
		}
	}
	return false
}

func buildProcessSignals(raw rawLogs, _ []timelineEvent) processSignals {
	commands := execveCommands(raw)
	attr := newAttributor(raw, commands)
	commands = attr.attributeCommands(commands)
	writers := firstWriters(raw.Trace)
	binLinks := declaredBinNames(raw.PackageSnapshot)

	var shellSpawns, downloaders, publishes, downloadExec, dependencyShells []execCommand
	var droppedThenExec, buildOutputs []droppedExec
	harnessExcluded, dependencyExcluded := 0, 0
	fsChanged := make(map[string]bool, len(raw.FSDiff))
	for _, p := range raw.FSDiff {
		fsChanged[strings.TrimSpace(p)] = true
	}
	shipped := shippedPaths(raw.PackageFiles)

	for _, c := range commands {
		// commands/process_tree below stay the full raw list -- same
		// transparency call as changed_paths keeping the AWS canary write --
		// but the derived shell/downloader signals must not count the
		// harness's own launcher as package behavior.
		//
		// The same holds for every exec whose owner is not the package or one
		// of its dependencies: the outermost npm, the probe's own node
		// processes and PID 1. See attribution.go.
		if isNonPackageOwner(c.Owner) {
			harnessExcluded++
			continue
		}
		base := path.Base(c.Pathname)
		argv0Base := ""
		if len(c.Argv) > 0 {
			argv0Base = path.Base(c.Argv[0])
		}
		isShell := shellBasenames[base] || shellBasenames[argv0Base]
		// A dependency's install script is the dependency's: out of every list that
		// counts toward a promotion. A compiled addon it runs is still sorted into
		// build_outputs_executed below, which accuses nobody.
		dependency := isDependencyLifecycle(c)
		if dependency {
			dependencyExcluded++
			if isShell {
				dependencyShells = append(dependencyShells, c)
			}
		} else {
			if isNpmPublish(c) {
				publishes = append(publishes, c)
			}
			if isShell {
				shellSpawns = append(shellSpawns, c)
			}
			if downloaderBasenames[base] || downloaderBasenames[argv0Base] {
				downloaders = append(downloaders, c)
			}
			if pipesDownloadToShell(c) {
				downloadExec = append(downloadExec, c)
			}
		}
		// Keep the fs-diff/exec proxy independent of supplemental chmod attempts.
		// A file the tarball shipped is not a drop: npm unpacks after the start
		// marker, so the package's own binary is in fs-diff like anything else.
		if fsChanged[c.Pathname] && !isProbeArtifact(c.Pathname) && !isShipped(c.Pathname, shipped) {
			d := classifyDropped(c, writers, commands, attr, binLinks)
			switch d.FileOrigin {
			case originInstaller, originBuildTool:
				buildOutputs = append(buildOutputs, d)
			case originDownloader:
				if !dependency {
					downloadExec = append(downloadExec, c)
					droppedThenExec = append(droppedThenExec, d)
				}
			default:
				if !dependency {
					droppedThenExec = append(droppedThenExec, d)
				}
			}
		}
	}

	return processSignals{
		Commands:                    orEmpty(commands),
		ShellSpawns:                 orEmpty(shellSpawns),
		DownloaderInvocations:       orEmpty(downloaders),
		DroppedThenExecuted:         orEmpty(droppedThenExec),
		BuildOutputsExecuted:        orEmpty(buildOutputs),
		DownloadThenExecute:         orEmpty(downloadExec),
		NpmPublishInvocations:       orEmpty(publishes),
		ProcessTree:                 buildProcessTree(commands),
		HarnessCommandsExcluded:     harnessExcluded,
		DependencyShellSpawns:       orEmpty(dependencyShells),
		DependencyLifecycleExcluded: dependencyExcluded,
		KnownGaps: []string{
			"mount, setns and unshare are not observed. dropped_then_executed uses fs-diff and execve minus the tarball's own files (package-files.log); direct chmod attempts are recorded separately in filesystem_signals.json.",
			"process tree depth/parentage relies on execve's own contextData (threadGroupId/parentThreadGroupId); a process that never itself calls execve (e.g. a plain fork with no exec) won't appear as a node here.",
			"harness_commands_excluded counts execs whose owner is harness, installer or runtime (PID 1's entrypoint and keepalive, the outermost npm, the probe's own node processes) dropped from shell_spawns/downloader_invocations/dropped_then_executed/npm_publish_invocations; commands/process_tree still list them for transparency.",
			"dependency_lifecycle_excluded counts execs a dependency's install script ran (owner dependency, trigger lifecycle), dropped from the same derived lists; dependency_shell_spawns lists the shells among them. A dependency process started by the function-call or bin probe is still counted.",
			"owner on each command comes from the process tree and the lifecycle script's cwd (attribution.go). A process whose ancestry the trace did not capture is owner unknown and still counted.",
		},
	}
}

func buildProcessTree(commands []execCommand) []processTreeNode {
	byPid := make(map[int32]execCommand, len(commands))
	pidSet := make(map[int32]bool, len(commands))
	for _, c := range commands {
		byPid[c.Pid] = c
		pidSet[c.Pid] = true
	}

	depth := make(map[int32]int, len(commands))
	var resolve func(pid int32, seen map[int32]bool) int
	resolve = func(pid int32, seen map[int32]bool) int {
		if d, ok := depth[pid]; ok {
			return d
		}
		c, ok := byPid[pid]
		if !ok || !pidSet[c.Ppid] || seen[c.Ppid] {
			depth[pid] = 0
			return 0
		}
		seen[c.Ppid] = true
		d := resolve(c.Ppid, seen) + 1
		depth[pid] = d
		return d
	}

	var nodes []processTreeNode
	for pid, c := range byPid {
		nodes = append(nodes, processTreeNode{
			Pid: pid, Ppid: c.Ppid, Depth: resolve(pid, map[int32]bool{pid: true}), Pathname: c.Pathname,
		})
	}
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Depth != nodes[j].Depth {
			return nodes[i].Depth < nodes[j].Depth
		}
		return nodes[i].Pid < nodes[j].Pid
	})
	return nodes
}

// orEmpty keeps JSON output as `[]` instead of `null` for readers that don't
// handle a missing/null array field gracefully.
func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// isNpmPublish matches an npm CLI exec whose subcommand is publish. npm's own
// argv is ["node", ".../npm-cli.js", "publish", ...] or ["npm", "publish"];
// a `sh -c "npm publish"` wrapper is matched through the npm it execs.
func isNpmPublish(c execCommand) bool {
	for i, arg := range c.Argv {
		if arg == "npm" || strings.HasSuffix(arg, "/npm") || strings.HasSuffix(arg, "/npm-cli.js") {
			for _, rest := range c.Argv[i+1:] {
				if strings.HasPrefix(rest, "-") {
					continue
				}
				return rest == "publish"
			}
			return false
		}
	}
	return false
}
