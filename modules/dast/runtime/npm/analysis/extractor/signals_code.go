package main

import (
	"sort"
	"strconv"
	"strings"
)

var sensitiveRequireTargets = map[string]bool{
	"child_process": true, "vm": true, "http": true, "https": true, "net": true,
	"dgram": true, "tls": true, "dns": true, "cluster": true, "worker_threads": true,
}

// Retention is deliberately broader than the existing verdict counter. Keep
// fs and node: aliases as evidence without changing sensitive_requires or a
// run's rollup grade as part of this volume-control fix.
func retainRequireEvidence(specifier string) bool {
	canonical := strings.TrimPrefix(specifier, "node:")
	return sensitiveRequireTargets[canonical] || canonical == "fs" || canonical == "fs/promises"
}

// Built into Node itself -- never a declared dependency, so excluded from
// the declared-vs-loaded comparison below to avoid drowning it in noise.
var nodeCoreModules = map[string]bool{
	"fs": true, "path": true, "os": true, "http": true, "https": true, "net": true,
	"dgram": true, "tls": true, "dns": true, "cluster": true, "worker_threads": true,
	"child_process": true, "crypto": true, "util": true, "events": true, "stream": true,
	"buffer": true, "url": true, "querystring": true, "zlib": true, "assert": true,
	"vm": true, "module": true, "process": true, "readline": true, "timers": true,
	"string_decoder": true, "punycode": true, "v8": true, "perf_hooks": true,
	"async_hooks": true, "constants": true, "tty": true, "dns/promises": true, "fs/promises": true,
}

// Where sandbox/Dockerfile bakes our own instrumentation. hook.cjs records the
// calling frame for every event it writes, so a probe that reaches into the
// package is separable from the package acting on its own -- the same split
// PyPI makes with harness process records.
//
// This is not cosmetic. require-probe.js itself requires child_process, which
// is in sensitiveRequireTargets below, so before this every single run -- of
// every package, benign or not -- reported a sensitive module load that the
// analyzed package never performed.
const instrumentDirPrefix = "/instrument/"

// True when our own probe, not the package, produced this hook event.
//
// Two fields, because the hook sees two different shapes. An eval or an env
// read is logged from the calling frame, so caller_file names the file that did
// it. A require is intercepted at Module._load, so caller_file is always
// `node:internal/modules/cjs/loader` and the file that asked is `parent_module`
// instead -- checking only caller_file silently matched nothing for requires,
// which is the case this exists for.
//
// Deliberately narrower than "any internal caller": a package that calls into
// Node internals is still the package acting. Only our own instrumentation
// directory counts.
func isHarnessHookEvent(e hookEvent) bool {
	return strings.HasPrefix(e.CallerFile, instrumentDirPrefix) ||
		strings.HasPrefix(e.ParentModule, instrumentDirPrefix) ||
		strings.HasPrefix(e.Specifier, instrumentDirPrefix)
}

// How long after a base64 decode a subsequent eval/Function/vm call counts as
// "near" it. Timing alone only nominates a pair: a codec decoding an image
// while a validator compiles a schema has the same shape. A chain is a chain
// only when hook.cjs saw the decode's output inside the executed source (see
// its provenance()), and a pair from a log without that link is reported
// separately as base64_decode_near_exec.
const base64ExecWindow = 2.0 // seconds

type base64ExecChain struct {
	DecodeEvent  hookEvent `json:"decode_event"`
	ExecEvent    hookEvent `json:"exec_event"`
	DeltaSeconds float64   `json:"delta_seconds"`
	// True when the executed source contained the decode's output. Always true
	// in base64_decode_then_exec, always false in base64_decode_near_exec.
	ContentLinked bool `json:"content_linked"`
}

type declaredVsLoaded struct {
	Declared          []string `json:"declared"`
	ObservedLoaded    []string `json:"observed_loaded"`
	DeclaredNotLoaded []string `json:"declared_not_loaded"`
	LoadedNotDeclared []string `json:"loaded_not_declared"`
}

type codeSignals struct {
	EvalCalls            []hookEvent       `json:"eval_calls"`
	FunctionCtorCalls    []hookEvent       `json:"function_ctor_calls"`
	VMCalls              []hookEvent       `json:"vm_calls"`
	Base64DecodeThenExec []base64ExecChain `json:"base64_decode_then_exec"`
	Base64DecodeNearExec []base64ExecChain `json:"base64_decode_near_exec"`
	// eval/Function/vm whose source is written verbatim in the calling file --
	// shipped code, not code that arrived from somewhere. Kept out of the
	// counts above.
	ShippedLiteralExecs []hookEvent `json:"shipped_literal_execs"`
	Requires            []hookEvent `json:"requires"`
	// Ordinary dependency loads are counted after declared_vs_loaded is built,
	// then omitted from the published file. Their raw rows remain in code-exec.log.
	RequiresAggregatedDependency int                 `json:"requires_aggregated_dependency"`
	SensitiveRequires            []hookEvent         `json:"sensitive_requires"`
	DeclaredVsLoaded             declaredVsLoaded    `json:"declared_vs_loaded"`
	HighEntropyFiles             []staticScanFile    `json:"high_entropy_files"`
	RequireProbe                 []requireProbeEntry `json:"require_probe"`
	BinProbe                     []binProbeEntry     `json:"bin_probe"`
	// Reported rather than hidden: a reader can see how much was attributed to
	// our own probe, and a sudden change means the attribution broke rather
	// than that packages changed behavior.
	HarnessEventsExcluded int                       `json:"harness_events_excluded"`
	OtherOwnerEvents      map[string]map[string]int `json:"other_owner_events"`
	// Requires that threw (MODULE_NOT_FOUND for an optional dependency probed
	// with try/require is the usual case). They loaded nothing, so they are
	// kept out of sensitive_requires and declared_vs_loaded.
	RequiresFailed []hookEvent `json:"requires_failed"`
	// Requires of undeclared modules that the sandbox answered with a stand-in (sandbox/stubs).
	RequiresStubbed []hookEvent `json:"requires_stubbed"`
	KnownGaps       []string    `json:"known_gaps"`
}

func buildCodeSignals(raw rawLogs) codeSignals {
	var evalCalls, fnCalls, vmCalls, requires, sensitiveReqs, decodes, execEvents, requiresFailed, requiresStubbed, shipped []hookEvent
	harnessExcluded := 0
	otherOwners := map[string]map[string]int{}
	attr := newAttributor(raw, execveCommands(raw))
	hooked := attr.attributeHooks(raw.CodeExec)
	failed := map[string]bool{}
	for _, e := range hooked {
		if e.Type == "require_error" {
			failed[requireKey(e)] = true
			requiresFailed = append(requiresFailed, e)
		}
	}
	for _, e := range hooked {
		// A module the probe loaded is still evidence of what the package
		// pulls in, so `require` keeps its bookkeeping row below; what the
		// harness -- or Node, or npm -- must not do is produce a *decision*
		// signal. See attribution.go for how owner is decided.
		if e.Owner != ownerPackage && e.Type != "require" {
			if otherOwners[e.Owner] == nil {
				otherOwners[e.Owner] = map[string]int{}
			}
			otherOwners[e.Owner][e.Type]++
			if isNonPackageOwner(e.Owner) {
				harnessExcluded++
			}
			continue
		}
		isExec := e.Type == "eval" || e.Type == "function_ctor" || strings.HasPrefix(e.Type, "vm_")
		if isExec {
			execEvents = append(execEvents, e)
			if e.ShippedLiteral != nil && *e.ShippedLiteral {
				shipped = append(shipped, e)
				continue
			}
		}
		switch e.Type {
		case "eval":
			evalCalls = append(evalCalls, e)
		case "function_ctor":
			fnCalls = append(fnCalls, e)
		case "require_error":
			// Collected above.
		case "require":
			requires = append(requires, e)
			if failed[requireKey(e)] {
				continue
			}
			if e.Stubbed {
				requiresStubbed = append(requiresStubbed, e)
			}
			// require-probe.js requires child_process for its own work. Counting
			// that as the package loading a sensitive module fired on every run.
			if sensitiveRequireTargets[e.Specifier] {
				if e.Owner != ownerPackage {
					harnessExcluded++
				} else {
					sensitiveReqs = append(sensitiveReqs, e)
				}
			}
		case "base64_decode":
			decodes = append(decodes, e)
		default:
			if strings.HasPrefix(e.Type, "vm_") {
				vmCalls = append(vmCalls, e)
			}
		}
	}

	var chains, near []base64ExecChain
	for _, dec := range decodes {
		decT, ok := parseTime(dec.Time)
		if !ok {
			continue
		}
		for _, exe := range execEvents {
			if exe.Pid != dec.Pid {
				continue
			}
			exeT, ok := parseTime(exe.Time)
			if !ok {
				continue
			}
			delta := exeT.Sub(decT).Seconds()
			linked := dec.Seq != 0 && exe.DecodedMatchSeq != nil && *exe.DecodedMatchSeq == dec.Seq
			switch {
			case linked && delta >= 0:
				chains = append(chains, base64ExecChain{DecodeEvent: dec, ExecEvent: exe, DeltaSeconds: round3(delta), ContentLinked: true})
			case !linked && delta >= 0 && delta <= base64ExecWindow:
				near = append(near, base64ExecChain{DecodeEvent: dec, ExecEvent: exe, DeltaSeconds: round3(delta)})
			}
		}
	}
	sort.Slice(chains, func(i, j int) bool { return chains[i].DecodeEvent.Time < chains[j].DecodeEvent.Time })
	sort.Slice(near, func(i, j int) bool { return near[i].DecodeEvent.Time < near[j].DecodeEvent.Time })

	// devDependencies are deliberately excluded: npm never installs a
	// package's own devDependencies when it's pulled in as *someone else's*
	// dependency (only when developing that package directly) -- counting
	// them as "declared" made declared_not_loaded fire on almost every real
	// package, since most declare devDependencies for their own test suite.
	//
	// Only the analyzed package's own manifest counts, and only its own code's
	// requires. With dependencies installed the snapshot holds every manifest in
	// the tree: counting them all reported far too many "declared" names for a package
	// that declared a handful, and a dependency loading its own dependency says
	// nothing about the package's manifest. peerDependencies are declared too:
	// the package requires them and expects the host to provide them.
	target := targetPackageName(raw)
	targetManifest := ""
	if target != "" {
		targetManifest = "/app/node_modules/" + target + "/package.json"
	}
	declaredSet := map[string]bool{}
	for _, entry := range raw.PackageSnapshot {
		if entry.Content == nil || targetManifest == "" || entry.Path != targetManifest {
			continue
		}
		var m packageManifest
		if unmarshalLenient(entry.Content, &m) {
			for _, deps := range []map[string]string{m.Dependencies, m.OptionalDependencies, m.PeerDependencies} {
				for name := range deps {
					declaredSet[name] = true
				}
			}
		}
	}
	loadedSet := map[string]bool{}
	// An ESM import of a CommonJS dependency reaches the hook as a require of
	// the resolved file (/app/node_modules/yaml/dist/index.js) with no requesting
	// file, so whose import it was is unknown. It still shows the dependency was
	// loaded, so it clears declared_not_loaded; it never adds to
	// loaded_not_declared, which is a signal about the package's own code
	// (otherwise every declared dependency can read as unloaded).
	pathLoaded := map[string]bool{}
	for _, e := range requires {
		if failed[requireKey(e)] {
			continue
		}
		if e.Owner != ownerHarness {
			if name, ok := installedPackageName(e.Specifier); ok {
				pathLoaded[name] = true
			}
		}
		if e.Owner != ownerPackage {
			continue
		}
		// The package requiring its own subpath is not a load of anything else.
		if name, ok := topLevelPackageName(e.Specifier); ok && !nodeCoreModules[name] && name != target {
			loadedSet[name] = true
		}
	}

	var declared, loaded, declaredNotLoaded, loadedNotDeclared []string
	for name := range declaredSet {
		declared = append(declared, name)
		if pathLoaded[name] {
			loadedSet[name] = true
		}
		if !loadedSet[name] {
			declaredNotLoaded = append(declaredNotLoaded, name)
		}
	}
	for name := range loadedSet {
		loaded = append(loaded, name)
		if !declaredSet[name] {
			loadedNotDeclared = append(loadedNotDeclared, name)
		}
	}
	sort.Strings(declared)
	sort.Strings(loaded)
	sort.Strings(declaredNotLoaded)
	sort.Strings(loadedNotDeclared)
	visibleRequires, aggregatedDependencyRequires := compactCodeRequires(requires)

	entropyFiles := make([]staticScanFile, 0, len(raw.StaticScan.Files))
	for _, f := range raw.StaticScan.Files {
		if f.Skipped == "" {
			entropyFiles = append(entropyFiles, f)
		}
	}
	sort.Slice(entropyFiles, func(i, j int) bool { return entropyFiles[i].Entropy > entropyFiles[j].Entropy })
	if len(entropyFiles) > 10 {
		entropyFiles = entropyFiles[:10]
	}

	return codeSignals{
		EvalCalls:                    orEmpty(evalCalls),
		FunctionCtorCalls:            orEmpty(fnCalls),
		VMCalls:                      orEmpty(vmCalls),
		Base64DecodeThenExec:         orEmpty(chains),
		Base64DecodeNearExec:         orEmpty(near),
		ShippedLiteralExecs:          orEmpty(shipped),
		Requires:                     orEmpty(visibleRequires),
		RequiresAggregatedDependency: aggregatedDependencyRequires,
		SensitiveRequires:            orEmpty(sensitiveReqs),
		DeclaredVsLoaded: declaredVsLoaded{
			Declared: orEmpty(declared), ObservedLoaded: orEmpty(loaded),
			DeclaredNotLoaded: orEmpty(declaredNotLoaded), LoadedNotDeclared: orEmpty(loadedNotDeclared),
		},
		HighEntropyFiles:      orEmpty(entropyFiles),
		HarnessEventsExcluded: harnessExcluded,
		OtherOwnerEvents:      otherOwners,
		RequiresFailed:        orEmpty(requiresFailed),
		RequiresStubbed:       orEmpty(requiresStubbed),
		RequireProbe:          orEmpty(raw.RequireProbe.Probed),
		BinProbe:              orEmpty(raw.RequireProbe.BinProbed),
		KnownGaps: []string{
			"only observable for Node processes -- see sandbox/instrument/hook.cjs. A non-Node payload (raw shell, a native binary) is invisible here; check process_signals.json instead.",
			"requires omits ordinary dependency require() calls after counting them in requires_aggregated_dependency; code-exec.log retains the raw calls. The retained requires and sensitive_requires still include static calls -- distinguishing genuinely dynamic call sites needs AST analysis this pass doesn't do.",
			"global eval is replaced with a wrapper (see hook.cjs), which per the JS spec turns every eval(...) call into *indirect* eval (runs in global scope) -- a rare but real behavior change in the code being observed.",
			"declared_vs_loaded only knows about require() (CommonJS); a dynamic import() in an ESM package isn't captured by the current instrumentation.",
			"require_probe loads every module in the package (see summary.json's modules_enumerated/modules_loaded), but still only calls a small capped set of zero-argument exported functions, so malicious code gated behind a specific API call with real arguments has not fired yet. See process_signals.json/env_signals.json/etc. for whatever this probe itself triggered -- it's just another instrumented process, same as npm's own lifecycle scripts.",
			"module_sweep loading a file is not the same as a real consumer importing it: a module that throws on load (a browser bundle, a build script expecting argv) is recorded as failed and whatever it would have done never happened. modules_enumerated minus modules_loaded is the size of that blind spot, and module_sweep_budget_exhausted says whether the sweep even finished.",
			"bin_probe runs each CLI entry with no arguments -- a tool that needs a specific subcommand/flag to do anything interesting (most non-trivial CLIs) won't show much here beyond its own usage/help text. Non-Node bin scripts (shell, compiled binaries) still run and still get traced at the syscall level (process_signals.json), just without env-access.log/code-exec.log coverage.",
		},
	}
}

func compactCodeRequires(requires []hookEvent) ([]hookEvent, int) {
	kept := make([]hookEvent, 0, min(len(requires), 8192))
	aggregated := 0
	for _, event := range requires {
		if event.Owner == ownerDependency && !retainRequireEvidence(event.Specifier) {
			aggregated++
			continue
		}
		kept = append(kept, event)
	}
	return kept, aggregated
}

func topLevelPackageName(spec string) (string, bool) {
	if spec == "" || strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") || strings.HasPrefix(spec, "node:") {
		return "", false
	}
	if strings.HasPrefix(spec, "@") {
		parts := strings.SplitN(spec, "/", 3)
		if len(parts) >= 2 {
			return parts[0] + "/" + parts[1], true
		}
		return spec, true
	}
	parts := strings.SplitN(spec, "/", 2)
	return parts[0], true
}

// installedPackageName is the package a resolved file under /app/node_modules
// belongs to: the innermost node_modules, since npm nests a copy there when the
// top level holds another version.
func installedPackageName(spec string) (string, bool) {
	if !strings.HasPrefix(spec, "/app/node_modules/") {
		return "", false
	}
	const marker = "/node_modules/"
	return topLevelPackageName(spec[strings.LastIndex(spec, marker)+len(marker):])
}

// requireKey pairs a require with the require_error hook.cjs writes when that
// same call throws: same process, same specifier, same requesting file.
func requireKey(e hookEvent) string {
	return strconv.Itoa(e.Pid) + "\x00" + e.Specifier + "\x00" + e.ParentModule
}
