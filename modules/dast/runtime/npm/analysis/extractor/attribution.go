package main

import (
	"encoding/json"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Who did an event, and what made it happen.
//
// Before this every event in a run was the analyzed package's by default, and
// only two narrow exclusions existed: hook events whose caller sat in
// /instrument/, and PID 1's own execs. Everything else -- a dependency's
// lifecycle script, Node's loader enumerating the environment for a child
// process, npm itself, a function the probe called with synthesized arguments
// -- was reported as the package acting on its own. That merge made whole
// categories look like payload (Node loader, Undici and environment
// inheritance; probe-triggered calls read as the package's own initiative).
//
// owner answers "whose code": package | dependency | runtime | installer |
// harness | unknown. trigger answers "why it ran": lifecycle | require_probe |
// bin_probe | function_call_probe, or the stage name when no process link
// exists. Both are derived from what the run recorded -- stack frames, the
// execve tree, stage times -- and "unknown" is kept distinct rather than
// defaulting to package, so a consumer can tell "not attributable" from
// "attributed to the package".
const (
	ownerPackage    = "package"
	ownerDependency = "dependency"
	ownerRuntime    = "runtime"
	ownerInstaller  = "installer"
	ownerHarness    = "harness"
	ownerUnknown    = "unknown"

	triggerLifecycle    = "lifecycle"
	triggerRequireProbe = "require_probe"
	triggerBinProbe     = "bin_probe"
	triggerFunctionCall = "function_call_probe"
)

// Owners whose events never count toward a promotion. Their events stay in
// events.jsonl; they are simply not the package acting.
func isNonPackageOwner(owner string) bool {
	return owner == ownerRuntime || owner == ownerInstaller || owner == ownerHarness
}

// npm's own code, wherever the image put it. hook.cjs already skips the npm
// process itself (isNpmProcess), but a lifecycle wrapper npm spawns can still
// run frames from here.
var installerPathMarkers = []string{"/node_modules/npm/", "/node_modules/corepack/"}

// Process roles read straight off an execve's argv. Descendants inherit the
// nearest ancestor's role (see attributor.processRole).
const (
	roleHarness      = "harness"
	roleRequireProbe = "require_probe"
	roleCallWorker   = "call_worker"
	roleBinProbe     = "bin_probe"
	roleInstaller    = "installer"
)

type attributor struct {
	target  string
	parent  map[int32]int32
	role    map[int32]string
	cwd     map[int32]string
	stageOf func(string) string
	// entrypointChild marks the PID 1 children matched by isEntrypointCommand.
	entrypointChild map[int32]bool
	// execless marks the roles read from the instrument script a process opened
	// rather than from an execve (execlessRoles).
	execless map[int32]bool
	// execed is every pid that ran an execve the trace recorded.
	execed map[int32]bool
	// The target's bundleDependencies, from its snapshotted package.json. Nil
	// when that manifest was not captured: then nothing nested under the target
	// can be told to be a registry dependency (see ownerFromFile).
	bundled map[string]bool
}

// bundledDependencies reads the target's bundleDependencies (or the older
// bundledDependencies spelling): a name list, or true for every dependency.
// It returns nil when the target's manifest is not in the snapshot.
func bundledDependencies(raw rawLogs, target string) map[string]bool {
	if target == "" {
		return nil
	}
	want := "/app/node_modules/" + target + "/package.json"
	for _, entry := range raw.PackageSnapshot {
		if entry.Path != want || len(entry.Content) == 0 {
			continue
		}
		var m struct {
			Dependencies map[string]string `json:"dependencies"`
			Bundle       json.RawMessage   `json:"bundleDependencies"`
			Bundled      json.RawMessage   `json:"bundledDependencies"`
		}
		if !unmarshalLenient(entry.Content, &m) {
			return nil
		}
		out := map[string]bool{}
		for _, field := range []json.RawMessage{m.Bundle, m.Bundled} {
			var names []string
			var all bool
			switch {
			case json.Unmarshal(field, &names) == nil:
				for _, n := range names {
					out[n] = true
				}
			case json.Unmarshal(field, &all) == nil && all:
				for n := range m.Dependencies {
					out[n] = true
				}
			}
		}
		return out
	}
	return nil
}

// targetPackageName is the package this run analyzed. A registry spec names it
// directly; a local sample (hyena always stages one) does not, so the
// generated /app/package.json -- whose only dependency is the sample -- is
// consulted first.
func targetPackageName(raw rawLogs) string {
	// require-probe names the one dependency it loaded; it is the most direct
	// record, and the snapshot does not always carry /app/package.json.
	for _, p := range raw.RequireProbe.Probed {
		if p.Name != "" {
			return p.Name
		}
	}
	for _, entry := range raw.PackageSnapshot {
		if entry.Path != "/app/package.json" || len(entry.Content) == 0 {
			continue
		}
		var m packageManifest
		if unmarshalLenient(entry.Content, &m) {
			names := make([]string, 0, len(m.Dependencies))
			for name := range m.Dependencies {
				names = append(names, name)
			}
			sort.Strings(names)
			if len(names) > 0 {
				return names[0]
			}
		}
	}
	// snapshot-package-json.js walks only /app/node_modules, so a local sample
	// whose probe failed reaches here with no name yet. package-files.sh read it
	// from the tarball's own manifest. Without it every node_modules path,
	// including the target's own lifecycle cwd, would be filed as a dependency.
	if raw.LogDir != "" {
		if name, _ := readTextFile(filepath.Join(raw.LogDir, "package-name.txt")); strings.TrimSpace(name) != "" {
			return strings.TrimSpace(name)
		}
	}
	name, _ := packageNameFromSpec(raw.PackageSpec)
	return name
}

func newAttributor(raw rawLogs, commands []execCommand) attributor {
	a := attributor{
		target:  targetPackageName(raw),
		parent:  make(map[int32]int32, len(commands)),
		role:    map[int32]string{},
		cwd:     map[int32]string{},
		stageOf: buildStageResolver(raw.Stages),

		entrypointChild: map[int32]bool{},
		execless:        map[int32]bool{},
		execed:          map[int32]bool{},
	}
	a.bundled = bundledDependencies(raw, a.target)
	// A process that forked without exec has no command, and stopped every
	// lineage walk that reached it. Its parent and cwd come from the other
	// records that name them (lineage.go); an execve's own word stays first.
	lineage := buildLineage(raw, commands)
	for pid, ppid := range lineage.parent {
		if _, ok := a.parent[pid]; !ok {
			a.parent[pid] = ppid
		}
	}
	for pid, cwd := range lineage.cwd {
		if _, ok := a.cwd[pid]; !ok {
			a.cwd[pid] = cwd
		}
	}
	for pid, r := range execlessRoles(raw) {
		a.role[pid] = r
		a.execless[pid] = true
	}
	recon := entrypointReconPids(commands, lineage.parent)
	var installers []int32 // in the order the trace file lists them
	installerTime := map[int32]string{}
	for _, c := range commands {
		a.execed[c.Pid] = true
		a.parent[c.Pid] = c.Ppid
		if c.Cwd != "" {
			a.cwd[c.Pid] = c.Cwd
		}
		if isEntrypointCommand(c) || recon[c.Pid] {
			a.entrypointChild[c.Pid] = true
		}
		r := execRole(c)
		if r == "" && recon[c.Pid] {
			r = roleHarness
		}
		if r != "" {
			// A pid that execs twice (sh -> node) keeps its first harness role:
			// the probe's worker exec'ing into package code is still the probe.
			if _, seen := a.role[c.Pid]; !seen {
				a.role[c.Pid] = r
				if r == roleInstaller {
					installers = append(installers, c.Pid)
					installerTime[c.Pid] = c.Time
				}
			}
		}
	}
	// Two roles are only what they look like in context. A .bin path is the
	// probe's CLI run only under require-probe; npm's lifecycle runs the same
	// .bin shims (node-gyp, prebuild-install). And only the outermost npm is
	// the installer: an npm that a lifecycle script or a probed function starts
	// -- `npm publish` in a postinstall -- is the package acting, which is
	// exactly what must not be filed under the installer.
	var drop []int32
	for pid, r := range a.role {
		switch r {
		case roleBinProbe:
			if !a.hasAncestorRole(pid, roleRequireProbe) {
				drop = append(drop, pid)
			}
		case roleInstaller:
			if a.hasAncestorRole(pid, roleInstaller) || a.hasAncestorRole(pid, roleRequireProbe) ||
				a.hasAncestorRole(pid, roleCallWorker) || a.hasAncestorRole(pid, roleBinProbe) ||
				a.startedByARecordedProcess(pid) {
				drop = append(drop, pid)
			}
		}
	}
	for _, pid := range drop {
		delete(a.role, pid)
	}
	// One installer per run, the first npm started. Package code only runs once
	// that npm runs its lifecycle scripts (or after it, under the probe), so a
	// later npm is the package's -- including one started from a subshell
	// `( npm ... ) &`, whose forked parent has no exec of its own to record.
	// "First" is by when the exec happened, not where the trace file put it:
	// the collector writes events as they arrive, which is not always the order
	// they occurred. A time that does not parse, or a tie, keeps file order.
	first := int32(0)
	found := false
	for _, pid := range installers {
		if a.role[pid] != roleInstaller {
			continue
		}
		if !found {
			first, found = pid, true
			continue
		}
		t, ok := parseTime(installerTime[pid])
		ft, fok := parseTime(installerTime[first])
		if ok && fok && t.Before(ft) {
			first = pid
		}
	}
	for _, pid := range installers {
		if pid != first && a.role[pid] == roleInstaller {
			delete(a.role, pid)
		}
	}
	return a
}

func (a attributor) hasAncestorRole(pid int32, role string) bool {
	chain := a.lineage(pid)
	if len(chain) < 2 {
		return false
	}
	for _, p := range chain[1:] {
		if a.role[p] == role {
			return true
		}
	}
	return false
}

// startedByARecordedProcess finds an ancestor that executed a command, except
// PID 1. The harness's npm can sit below a fork-only shell whose parentage is
// known from the trace; that fork record must not make npm a package process.
// A package can also fork a shell before starting npm, so walk past fork-only
// ancestors until reaching a recorded exec or PID 1.
//
// "Ran an exec" is the execve itself, not a known parent. The registry install's
// `{ npm ...; echo $? > file; } | tee` subshell never execs, but its redirect is
// traced, so lineage knows its parent; that subshell is skipped like any other
// fork-only ancestor.
func (a attributor) startedByARecordedProcess(pid int32) bool {
	chain := a.lineage(pid)
	if len(chain) < 2 {
		return false
	}
	for _, ancestor := range chain[1:] {
		if ancestor == 1 {
			return false
		}
		if a.execed[ancestor] {
			return true
		}
	}
	return false
}

// lifecycleRoot is the process the installer started on pid's lineage: the
// lifecycle script's shell (or pid itself). False when pid is not below the
// installer, or a probe role sits between them.
func (a attributor) lifecycleRoot(pid int32) (int32, bool) {
	chain := a.lineage(pid)
	for i, p := range chain {
		if r, ok := a.role[p]; ok {
			if r != roleInstaller || i == 0 {
				return 0, false
			}
			return chain[i-1], true
		}
	}
	return 0, false
}

// execRole classifies one exec by what it ran. Empty means "no role of its
// own" -- the process inherits from its ancestors.
func execRole(c execCommand) string {
	if isHarnessRootPid(c) || isEntrypointCommand(c) {
		return roleHarness
	}
	for _, arg := range c.Argv {
		switch {
		case strings.HasSuffix(arg, "/instrument/call-worker.cjs"):
			return roleCallWorker
		case strings.HasSuffix(arg, "/instrument/require-probe.js"):
			return roleRequireProbe
		case strings.HasPrefix(arg, instrumentDirPrefix):
			return roleHarness
		case strings.Contains(arg, "/node_modules/.bin/"):
			return roleBinProbe
		case arg == "npm" || strings.HasSuffix(arg, "/npm") || strings.HasSuffix(arg, "/npm-cli.js"):
			return roleInstaller
		}
	}
	if path.Base(c.Pathname) == "npm" {
		return roleInstaller
	}
	return ""
}

// lineage walks pid and its ancestors, nearest first. Bounded so a cyclic
// ppid map from a partial trace cannot hang the extractor.
func (a attributor) lineage(pid int32) []int32 {
	var out []int32
	for i := 0; i < 64 && pid != 0; i++ {
		out = append(out, pid)
		next, ok := a.parent[pid]
		if !ok || next == pid {
			break
		}
		pid = next
	}
	return out
}

// processRole is the nearest role on pid's lineage, and whether pid holds it
// itself (as opposed to inheriting it).
func (a attributor) processRole(pid int32) (role string, own bool) {
	for i, p := range a.lineage(pid) {
		if r, ok := a.role[p]; ok {
			return r, i == 0
		}
	}
	return "", false
}

// ownerFromFile attributes a code location. node_modules paths name their
// package by the segment after the *last* node_modules, so a dependency nested
// inside the target is still a dependency -- unless the target shipped it.
//
// Two exceptions keep the target's own bytes out of the dependency exclusion:
// a folder under node_modules/<target>/node_modules/ that the target lists in
// bundleDependencies (or any, when its manifest was not captured) came in the
// target's own tarball, and with no target name nothing can be told apart, so
// the location stays unknown rather than a dependency's.
func (a attributor) ownerFromFile(file string) string {
	switch {
	case file == "":
		return ownerUnknown
	case strings.HasPrefix(file, instrumentDirPrefix):
		return ownerHarness
	case strings.HasPrefix(file, "node:") || strings.HasPrefix(file, "internal/"):
		return ownerRuntime
	}
	for _, marker := range installerPathMarkers {
		if strings.Contains(file, marker) {
			return ownerInstaller
		}
	}
	if name, ok := packageNameInPath(file); ok {
		if a.target == "" {
			return ownerUnknown
		}
		if name == a.target {
			return ownerPackage
		}
		// npm also nests a registry dependency under the target when versions
		// conflict, so the path alone does not say the target shipped it.
		if strings.Contains(file, "/node_modules/"+a.target+"/node_modules/") &&
			(a.bundled == nil || a.bundled[name]) {
			return ownerPackage
		}
		return ownerDependency
	}
	return ownerUnknown
}

func packageNameInPath(file string) (string, bool) {
	const marker = "/node_modules/"
	i := strings.LastIndex(file, marker)
	if i < 0 {
		return "", false
	}
	rest := file[i+len(marker):]
	parts := strings.SplitN(rest, "/", 3)
	if len(parts) == 0 || parts[0] == "" || parts[0] == ".bin" {
		return "", false
	}
	if strings.HasPrefix(parts[0], "@") {
		if len(parts) < 2 {
			return "", false
		}
		return parts[0] + "/" + parts[1], true
	}
	return parts[0], true
}

// ownerFromProcess attributes by process tree when no code location exists.
// A lifecycle script runs with cwd inside the package npm is building, which
// is how a dependency's postinstall is told apart from the target's.
func (a attributor) ownerFromProcess(pid int32) string {
	if pid == 0 {
		return ownerUnknown
	}
	role, own := a.processRole(pid)
	if own && a.execless[pid] {
		// The probe's own process runs both its script and the package's code;
		// with no code location, which one acted is not known. Its children
		// still inherit the role below.
		return ownerUnknown
	}
	if own {
		switch role {
		case roleHarness, roleRequireProbe, roleCallWorker:
			return ownerHarness
		case roleInstaller:
			return ownerInstaller
		}
	}
	// Under npm, the lifecycle root -- the process npm itself started -- decides.
	// npm sets its cwd to the package it is building; anything below it can
	// `cd` into a dependency's folder, and a target's postinstall that did so
	// must not pass for that dependency's install script.
	if root, ok := a.lifecycleRoot(pid); ok {
		if cwd, ok := a.cwd[root]; ok {
			if owner := a.ownerFromFile(strings.TrimSuffix(cwd, "/") + "/"); owner == ownerPackage || owner == ownerDependency {
				return owner
			}
		}
	}
	for _, p := range a.lineage(pid) {
		if r, ok := a.role[p]; ok && r != roleInstaller {
			break // crossed into the probe's own subtree: no lifecycle cwd applies
		}
		if cwd, ok := a.cwd[p]; ok {
			if owner := a.ownerFromFile(strings.TrimSuffix(cwd, "/") + "/"); owner == ownerPackage || owner == ownerDependency {
				return owner
			}
		}
	}
	switch role {
	case roleCallWorker, roleRequireProbe, roleBinProbe:
		// Code the probe loaded or ran on the package's behalf.
		return ownerPackage
	case roleHarness:
		// gzip under the entrypoint's tar. Only a matched entrypoint command
		// passes its role down: PID 1 holds the harness role too, and a package
		// daemon re-parented to it must stay unattributed.
		if a.entrypointChild[a.roleHolder(pid)] {
			return ownerHarness
		}
	}
	return ownerUnknown
}

// networkOwner is ownerFromProcess for a connect, lookup or request. The require
// probe and the call worker load the package's code into their own process, and
// none of the instrument scripts opens a socket, so traffic from that process is
// the package's.
func (a attributor) networkOwner(pid int32) string {
	if pid <= 0 {
		return ownerUnknown
	}
	if role, own := a.processRole(pid); own && (role == roleRequireProbe || role == roleCallWorker) {
		return ownerPackage
	}
	return a.ownerFromProcess(pid)
}

// actorOwner decides a lookup or request's owner: by the code that made it
// when hook.cjs recorded that, by the process otherwise.
func (a attributor) actorOwner(n networkActor) string {
	if n.origin != nil {
		if owner := a.hookOwner(*n.origin); owner != ownerUnknown {
			return owner
		}
	}
	return a.networkOwner(n.Pid)
}

// roleHolder is the nearest pid on pid's lineage that holds a role, or 0.
func (a attributor) roleHolder(pid int32) int32 {
	for _, p := range a.lineage(pid) {
		if _, ok := a.role[p]; ok {
			return p
		}
	}
	return 0
}

// triggerFor names why pid ran, falling back to the stage when no process
// link exists (a DNS query, a sinkholed request with no attributable connect).
func (a attributor) triggerFor(pid int32, at string) string {
	if pid != 0 {
		switch role, _ := a.processRole(pid); role {
		case roleCallWorker:
			return triggerFunctionCall
		case roleBinProbe:
			return triggerBinProbe
		case roleRequireProbe:
			return triggerRequireProbe
		case roleInstaller:
			return triggerLifecycle
		}
	}
	switch stage := a.stageOf(at); stage {
	case "install":
		return triggerLifecycle
	case "require_probe":
		return triggerRequireProbe
	default:
		return stage
	}
}

// hookOwner attributes one hook event. The stack frame is the strongest
// evidence; the process tree is the fallback when the frame is Node's own.
func (a attributor) hookOwner(e hookEvent) string {
	if isHarnessHookEvent(e) {
		return ownerHarness
	}
	var file string
	switch {
	case e.Type == "require" || e.Type == "require_error":
		file = e.ParentModule
	case e.OriginFile != nil && *e.OriginFile == "":
		// hook.cjs walked the whole stack and found no user frame: Node itself
		// did this (its loader, Undici, a timer it owns).
		return ownerRuntime
	case e.OriginFile != nil:
		file = *e.OriginFile
	case !e.CallerInternal:
		// Logs from before hook.cjs recorded origin_file. The immediate frame
		// is the best there is; a runtime-internal one says nothing about whose
		// code asked, so it falls through to the process tree.
		file = e.CallerFile
	}
	if owner := a.ownerFromFile(file); owner != ownerUnknown {
		return owner
	}
	return a.ownerFromProcess(int32(e.Pid))
}

func (a attributor) execOwner(c execCommand) string {
	return a.ownerFromProcess(c.Pid)
}

func (a attributor) attributeCommands(commands []execCommand) []execCommand {
	out := make([]execCommand, len(commands))
	for i, c := range commands {
		c.Owner = a.execOwner(c)
		c.Trigger = a.triggerFor(c.Pid, c.Time)
		out[i] = c
	}
	return out
}

func (a attributor) attributeHooks(events []hookEvent) []hookEvent {
	out := make([]hookEvent, len(events))
	for i, e := range events {
		e.Owner = a.hookOwner(e)
		e.Trigger = a.triggerFor(int32(e.Pid), e.Time)
		out[i] = e
	}
	return out
}

// attributeRequests fills owner/trigger on the sinkholed requests the packet
// capture could not trace (network_actors.go): a run from before netsim
// recorded the client port, or a request whose SYN is not in the capture. Such
// a request inherits the process of the connect() nearest in time -- the same
// link chain verification relies on (see chainVerifier.requestActor) -- and says
// so in its attribution. One with no such connect stays unknown.
func attributeRequests(events []timelineEvent, raw rawLogs, n networkSignals, p processSignals) {
	attr := newAttributor(raw, p.Commands)
	verifier := newChainVerifier(n, p, defaultCorrelationWindowS)
	for i := range events {
		if events[i].Source != "network" || events[i].Kind != "sinkholed_request" {
			continue
		}
		detail, ok := events[i].Detail.(sinkholedRequestEvent)
		if !ok || detail.Pid > 0 || detail.Attribution == attributionAmbiguous {
			continue
		}
		pid, ok := verifier.requestActor(events[i].Time)
		if !ok {
			continue
		}
		detail.networkActor = networkActor{Pid: pid, Ppid: attr.parent[pid], Attribution: attributionTimeNearest}
		events[i].Detail = detail
		events[i].Owner = attr.networkOwner(pid)
		events[i].Trigger = attr.triggerFor(pid, events[i].Time)
	}
}

// entrypoint.sh's own bookkeeping, run as direct children of PID 1 around the
// install. Matched on the exact command lines rather than "any child of PID 1",
// because a package process that double-forks is re-parented to PID 1 too and
// must not be filed under the harness.
var entrypointCommands = map[string]bool{
	"touch /tmp/.dast-start":               true,
	"cat /tmp/.dast-id-output":             true,
	"cat /tmp/.dast-uname-output":          true,
	"cat /tmp/.dast-hosts-output":          true,
	"touch /tmp/.dast-done":                true,
	"mkdir -p /home/dev/.aws":              true,
	"chmod 600 /home/dev/.aws/credentials": true,
	// The registry install's copy of npm's output (entrypoint.sh).
	"tee /tmp/.dast-npm-install.log": true,
}

// entrypoint.sh learns this sandbox's own values before anything else runs: `id`,
// `uname -a` and `cat /etc/hosts`, in that order, right after `touch /tmp/.dast-start`
// (request evidence matches them against what a request carries). These are the
// commands a recon payload runs too, so unlike the bookkeeping above they cannot be
// matched on the command line alone: a package process that double-forks is
// re-parented to PID 1 and could run the very same `id`.
//
// What tells the entrypoint's from a package's is position. Nothing of the package
// runs before the entrypoint reaches its install, so the three are the harness's only
// while they are the entrypoint's leading execs -- each a direct child of PID 1 (or
// of a subshell PID 1 forked and that never ran an exec of its own), in that order.
// The first other exec closes the window, and nothing after it matches.
var entrypointReconSteps = []string{"id", "uname -a", "cat /etc/hosts"}

func entrypointReconPids(commands []execCommand, parent map[int32]int32) map[int32]bool {
	recon := map[int32]bool{}
	ordered := append([]execCommand(nil), commands...)
	chronological := true
	for _, c := range ordered {
		if _, ok := parseTime(c.Time); !ok {
			chronological = false
			break
		}
	}
	if chronological {
		sort.SliceStable(ordered, func(i, j int) bool {
			ti, _ := parseTime(ordered[i].Time)
			tj, _ := parseTime(ordered[j].Time)
			return ti.Before(tj)
		})
	}
	execed := map[int32]bool{}
	for _, c := range commands {
		execed[c.Pid] = true
	}
	next := 0
	for _, c := range ordered {
		if isHarnessRootPid(c) {
			continue
		}
		line := strings.Join(c.Argv, " ")
		directChild := c.Ppid == 1 || (parent[c.Ppid] == 1 && !execed[c.Ppid])
		if !directChild {
			break
		}
		if line == "touch /tmp/.dast-start" {
			continue
		}
		matched := false
		for i := next; i < len(entrypointReconSteps); i++ {
			if entrypointReconSteps[i] == line {
				recon[c.Pid] = true
				next = i + 1
				matched = true
				break
			}
		}
		if !matched {
			break
		}
	}
	return recon
}

func isEntrypointCommand(c execCommand) bool {
	return c.Ppid == 1 && (entrypointCommands[strings.Join(c.Argv, " ")] || isOfflineInstallCommand(c.Argv))
}

// The node -e programs entrypoint.sh's offline install runs, verbatim. The
// test reads entrypoint.sh so a change there cannot silently drop a match.
var entrypointNodeScripts = func() map[string]bool {
	scripts := map[string]bool{}
	for _, s := range []string{
		`const fs=require("fs"); const p=JSON.parse(fs.readFileSync(process.argv[1],"utf8")); const n=p.name; if(typeof n!=="string" || !/^(?:@[A-Za-z0-9_-]+\/)?[A-Za-z0-9_-][A-Za-z0-9_.-]*$/.test(n)) process.exit(2); process.stdout.write(n)`,
		`const fs=require("fs"); fs.writeFileSync(process.env.DAST_APP_ROOT+"/package.json",JSON.stringify({private:true,dependencies:{[process.argv[1]]:"file:"+process.argv[2]}}))`,
		`const p=require(process.argv[1]); process.stdout.write(String(p.scripts&&p.scripts[process.argv[2]]||""))`,
		`process.stdout.write(new Date().toISOString())`,
	} {
		scripts[s] = true
	}
	return scripts
}()

// isOfflineInstallCommand matches entrypoint.sh's local-tarball install: it
// unpacks the sample (and any mirrored dependency) and copies it into
// node_modules without npm. The arguments carry the package name, so these are
// matched on shape -- fixed paths the harness owns -- not on exact text. The
// lifecycle launch (`env ... /bin/sh -c <script>`) is deliberately absent: it
// is the package's code and is attributed by its cwd.
func isOfflineInstallCommand(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	switch strings.Join(argv, " ") {
	case "mkdir -p /app/.hyena-local /app/node_modules", "mkdir -p /app/node_modules", "mktemp -d":
		return true
	}
	under := func(p, dir string) bool { return strings.HasPrefix(p, dir) && !strings.Contains(p, "..") }
	switch argv[0] {
	case "node":
		return len(argv) >= 3 && argv[1] == "-e" && entrypointNodeScripts[argv[2]]
	case "tar":
		if len(argv) != 5 || argv[1] != "-xzf" || argv[3] != "-C" {
			return false
		}
		return (under(argv[2], "/samples/") && argv[4] == "/app/.hyena-local") ||
			(under(argv[2], "/mirror/") && under(argv[4], "/tmp/"))
	case "cp":
		if len(argv) != 4 || argv[1] != "-R" || !under(argv[3], "/app/node_modules/") {
			return false
		}
		return argv[2] == "/app/.hyena-local/package" || (under(argv[2], "/tmp/") && strings.HasSuffix(argv[2], "/package"))
	case "dirname":
		return len(argv) == 2 && under(argv[1], "/app/node_modules/")
	case "mkdir":
		return len(argv) == 3 && argv[1] == "-p" && under(argv[2], "/app/node_modules/")
	}
	return false
}
