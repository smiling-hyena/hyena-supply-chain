package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// summary is the compressed digest meant to be small enough to actually hand
// to something downstream (a human skimming the raw JSON today; an AI
// verdict prompt in a later phase -- see the design notes' scope split) --
// counts plus a handful of templated highlights, not the full signal detail
// each *_signals.json file already carries.
type summaryOutput struct {
	StraceStatus    straceStatus    `json:"strace_status"`
	RunID           string          `json:"run_id"`
	Package         string          `json:"package"`
	SandboxIdentity sandboxIdentity `json:"sandbox_identity,omitempty"`
	ExitCode        string          `json:"exit_code"`
	Counts          map[string]int  `json:"counts"`
	// Ordinary dependency requires omitted from the published timeline. They
	// remain in the raw hook log and in the counts computed before compaction.
	DependencyRequires   int                   `json:"dependency_requires"`
	EventFirstAt         string                `json:"event_first_at,omitempty"`
	EventLastAt          string                `json:"event_last_at,omitempty"`
	Highlights           []string              `json:"highlights"`
	VerifiedChainDetails []verifiedChainDetail `json:"verified_chain_details"`
	BehaviorFlow         behaviorFlowResult    `json:"behavior_flow"`
	// The destinations behind the network counts, carried in the digest rather
	// than only in network_signals.json because summary.json is what actually
	// travels downstream (hyena_dast's adapters read this file, not the signal
	// documents). External only -- the registry and this run's own plumbing stay
	// in network_signals.json where they can still be audited.
	NetworkIOCs []networkIOC `json:"network_iocs"`
	// What made each counted behavior run (attribution.go's trigger), per
	// behavior. A behavior seen only because the probe called an exported
	// function with synthesized arguments is listed in ProbeOnlyBehaviors: the
	// package did it, but not on its own initiative, so the rollup caps it at
	// review instead of treating it as an attack the package started.
	BehaviorTriggers map[string]map[string]int `json:"behavior_triggers"`
	// Counter-evidence for a static finding: a source path that sends data
	// or pulls a payload, which this run executed without seeing it happen.
	// Set only when the run observed the whole install and import; nil means
	// "could not tell", never "nothing happened".
	DynamicAbsence     *dynamicAbsence `json:"dynamic_absence"`
	ProbeOnlyBehaviors []string        `json:"probe_only_behaviors"`

	// The whole probe record travels as well as the fields derived from it. The
	// derived fields answer "how far did it get"; this one keeps what was
	// actually loaded and why, which is what a citation in a report points at.
	RequireProbe requireProbeResult `json:"require_probe"`

	// Execution-coverage fields (see hyena_dast.contracts.ExecutionReport,
	// which npm_adapter.py builds from exactly these) -- what actually got
	// tried and how far it got, not just what was observed.
	EntryPoint           string                `json:"entry_point,omitempty"`
	EntryPointKind       string                `json:"entry_point_kind,omitempty"`
	EntryPointAttempts   []entryPointAttempt   `json:"entry_point_attempts"`
	CalledFunctions      []calledFunctionEntry `json:"called_functions"`
	ModuleSweep          []moduleSweepEntry    `json:"module_sweep"`
	ModuleSweepExhausted bool                  `json:"module_sweep_budget_exhausted"`
	FallbackUsed         bool                  `json:"fallback_used"`
	FallbackLoaded       []string              `json:"fallback_loaded"`
	InstallSucceeded     bool                  `json:"install_succeeded"`
	InstallFailure       *installFailure       `json:"install_failure"`
	// How the sandbox installed: through the registry front, offline, or
	// offline after a registry install failed (registry_install.go).
	InstallMode       *installMode `json:"install_mode,omitempty"`
	RequireOrImportOK bool         `json:"require_or_import_succeeded"`
	// Probed packages that did not load for a reason that is the sandbox's
	// blind spot, not the package's behavior -- see observation_gaps.go.
	RequireProbeGaps []requireProbeGap `json:"require_probe_gaps"`
	// The same gaps as flat labels, the shape issue #54 asked for
	// ("require_probe_" + failure_kind), for consumers that only need to know
	// which kind of blind spot it was. require_probe_gaps keeps the detail
	// (which dependency was missing) that the labels cannot carry.
	ObservationGaps       []string       `json:"observation_gaps"`
	Stages                []stageAttempt `json:"stages"`
	ObservabilityOK       bool           `json:"observability_ok"`
	ObservabilityFailures []string       `json:"observability_failures"`
	ResourceLimitsOK      bool           `json:"resource_limits_ok"`
	ResourceLimitFailures []string       `json:"resource_limit_failures"`
}

type verifiedChainDetail struct {
	SourceKind   string `json:"source_kind"`
	SourceOwner  string `json:"source_owner"`
	SourceStage  string `json:"source_stage"`
	NetworkKind  string `json:"network_kind"`
	NetworkOwner string `json:"network_owner"`
	NetworkStage string `json:"network_stage"`
	Count        int    `json:"count"`
}

func summarizeVerifiedChains(chains []correlationChain) []verifiedChainDetail {
	byKey := map[string]*verifiedChainDetail{}
	var keys []string
	for _, chain := range chains {
		if !chain.Verified || len(chain.Events) < 2 {
			continue
		}
		a, b := chain.Events[0], chain.Events[1]
		key := strings.Join([]string{a.Kind, a.Owner, a.Stage, b.Kind, b.Owner, b.Stage}, "\x00")
		if byKey[key] == nil {
			byKey[key] = &verifiedChainDetail{SourceKind: a.Kind, SourceOwner: a.Owner, SourceStage: a.Stage, NetworkKind: b.Kind, NetworkOwner: b.Owner, NetworkStage: b.Stage}
			keys = append(keys, key)
		}
		byKey[key].Count++
	}
	sort.Strings(keys)
	out := make([]verifiedChainDetail, 0, len(keys))
	for _, key := range keys {
		out = append(out, *byKey[key])
	}
	return out
}

func buildSummary(logDir string, raw rawLogs, p processSignals, fsig filesystemSignals, n networkSignals, e envSignals, c codeSignals, t timingSignals, ev evasionSignals, rep reputationContext, corr correlationsResult) summaryOutput {
	counts := map[string]int{
		"sleep_requests":              len(ev.SleepRequests),
		"long_sleep_requests":         len(ev.LongSleepRequests),
		"sleep_completions":           len(ev.SleepCompletions),
		"sleep_then_activity":         len(ev.SleepThenActivity),
		"chmod_attempts":              len(fsig.ChmodAttempts),
		"chmod_successes":             chmodSuccessCount(fsig.ChmodResults),
		"commands":                    len(p.Commands),
		"shell_spawns":                len(p.ShellSpawns),
		"dependency_shell_spawns":     len(p.DependencyShellSpawns),
		"downloader_invocations":      len(p.DownloaderInvocations),
		"dropped_then_executed":       len(p.DroppedThenExecuted),
		"build_outputs_executed":      len(p.BuildOutputsExecuted),
		"download_then_execute":       len(p.DownloadThenExecute),
		"changed_paths":               len(fsig.ChangedPaths),
		"outside_package_dir":         len(fsig.OutsidePackageDir),
		"agent_config_writes":         len(fsig.AgentConfigWrites),
		"sensitive_path_hits":         len(fsig.SensitivePathHits),
		"autostart_writes":            len(fsig.AutostartWrites),
		"dns_queries":                 len(n.DNSQueries),
		"sinkholed_requests":          len(n.SinkholedRequests),
		"ip_hardcode_bypass_attempts": len(n.IPHardcodeBypassAttempts),
		"connection_failures":         len(n.ConnectionFailures),
		"sni_mismatches":              len(n.SNIMismatches),
		// Distinct destinations the package itself aimed at, with this run's own
		// plumbing and the npm registry excluded (signals_network_iocs.go's
		// classification). The count is of destinations, not of requests.
		"external_network_iocs": len(externalIOCs(n.NetworkIOCs)),
		// Cloud metadata endpoints and loopback/private/link-local addresses
		// the package aimed at. Neither can carry data to a third party on its
		// own; metadata followed by a public transmission is a chain instead.
		"metadata_endpoint_iocs":  iocClassCount(n.NetworkIOCs, "metadata"),
		"local_network_iocs":      iocClassCount(n.NetworkIOCs, "local"),
		"env_full_enumerations":   len(e.FullEnumerationEvents),
		"env_enum_near_network":   len(e.EnumerationNearNetworkActivity),
		"eval_calls":              len(c.EvalCalls),
		"function_ctor_calls":     len(c.FunctionCtorCalls),
		"base64_decode_then_exec": len(c.Base64DecodeThenExec),
		"base64_decode_near_exec": len(c.Base64DecodeNearExec),
		"shipped_literal_execs":   len(c.ShippedLiteralExecs),
		"sensitive_requires":      len(c.SensitiveRequires),
		"requires_failed":         len(c.RequiresFailed),
		"requires_stubbed":        len(c.RequiresStubbed),
		"npm_publish_invocations": len(p.NpmPublishInvocations),
		// How much of the above was our own probe rather than the package. Kept
		// visible so a reader can tell a quiet package from broken attribution.
		"harness_events_excluded":    c.HarnessEventsExcluded + e.HarnessEventsExcluded,
		"declared_not_loaded":        len(c.DeclaredVsLoaded.DeclaredNotLoaded),
		"loaded_not_declared":        len(c.DeclaredVsLoaded.LoadedNotDeclared),
		"ci_env_var_checks":          len(ev.CIEnvVarChecks),
		"vm_fingerprint_file_access": len(ev.VMFingerprintFileAccess),
		"host_info_reads":            len(ev.HostInfoReads),
		"require_probe_errors":       requireProbeErrorCount(c.RequireProbe),
		"bin_probe_count":            len(c.BinProbe),
		"bin_probe_timeouts":         binProbeTimeoutCount(c.BinProbe),
		"correlation_chains":         len(corr.Chains),
		// Only the verified subset may promote a rollup severity; the total
		// above stays as evidence. See signals_correlations.go's Verified.
		"verified_correlation_chains": verifiedChainCount(corr.Chains),
		// Sinkholed requests whose body/path matched a sensitive-data pattern.
		// A lead for review, never a confirmed transmission -- nothing leaves
		// the sandbox, and the pattern says nothing about the destination's
		// trust state.
		"exfil_pattern_requests": exfilPatternRequestCount(n.SinkholedRequests),
		// The subset whose match was a secret's value or a whole credentials
		// file, not a field name every API client sends (signals_canary.go).
		"exfil_value_pattern_requests": exfilValuePatternRequestCount(n.SinkholedRequests),
		// Requests that carried a planted canary value: to the service the
		// credential belongs to (a client authenticating) or anywhere else.
		"canary_to_own_service":     canaryRequestCount(n.SinkholedRequests, false),
		"canary_to_third_party":     canaryRequestCount(n.SinkholedRequests, true),
		"exported_functions_called": calledFunctionCount(raw.RequireProbe.CalledFunctions),
		// How much of the package actually got executed at import time, as
		// opposed to just the one entry point. modules_enumerated -
		// modules_loaded is the failure tail worth looking at.
		"modules_enumerated": raw.RequireProbe.ModuleSweepEnumerated,
		"modules_loaded":     raw.RequireProbe.ModuleSweepLoaded,
		"call_candidates":    len(raw.RequireProbe.CalledFunctions),
		// A call that threw and a call that returned having done nothing are
		// both "did not fire", and they need completely different fixes: the
		// first means the arguments were the wrong shape, the second means a
		// condition inside the function was not met. Counted separately because
		// only one of them argues for better type information.
		"calls_exception":  callOutcomeCount(raw.RequireProbe.CalledFunctions, "exception"),
		"calls_rejected":   callOutcomeCount(raw.RequireProbe.CalledFunctions, "rejected"),
		"calls_timeout":    callOutcomeCount(raw.RequireProbe.CalledFunctions, "timeout"),
		"calls_type_error": callErrorTypeCount(raw.RequireProbe.CalledFunctions, "TypeError"),
	}

	triggers := behaviorTriggers(p, e, c)

	var highlights []string
	if raw.RequireProbe.Error != "" {
		counts["require_probe_errors"]++
	}
	add := func(format string, args ...any) { highlights = append(highlights, fmt.Sprintf(format, args...)) }

	if counts["long_sleep_requests"] > 0 {
		add("%d sleep request(s) of 1 minute or more -- treated as a sandbox evasion pattern", counts["long_sleep_requests"])
	}
	if counts["sleep_then_activity"] > 0 {
		add("%d case(s) of activity resuming in the same stage after a sleep ended", counts["sleep_then_activity"])
	}
	if counts["chmod_successes"] > 0 {
		add("%d case(s) of a file permission change actually applied (%d attempted)", counts["chmod_successes"], counts["chmod_attempts"])
	}
	if counts["shell_spawns"] > 0 {
		add("%d shell process spawn(s)", counts["shell_spawns"])
	}
	if counts["npm_publish_invocations"] > 0 {
		add("%d npm publish run(s) during install or probe -- self-propagation pattern", counts["npm_publish_invocations"])
	}
	if counts["downloader_invocations"] > 0 {
		add("downloader tool (curl/wget etc.) ran %d time(s)", counts["downloader_invocations"])
	}
	if counts["download_then_execute"] > 0 {
		add("%d case(s) of content fetched by a downloader being executed", counts["download_then_execute"])
	}
	if counts["build_outputs_executed"] > 0 {
		add("%d case(s) of files unpacked by npm or build tool output being executed -- normal build pattern", counts["build_outputs_executed"])
	}
	if counts["dropped_then_executed"] > 0 {
		add("%d case(s) of a file created during install being executed directly afterwards", counts["dropped_then_executed"])
	}
	if counts["outside_package_dir"] > 0 {
		add("%d write(s) to paths outside /app (outside the package install directory)", counts["outside_package_dir"])
	}
	if counts["sensitive_path_hits"] > 0 {
		add("%d access(es) to sensitive paths (SSH keys, AWS credentials, etc.)", counts["sensitive_path_hits"])
	}
	if counts["autostart_writes"] > 0 {
		add("%d write(s) to autostart locations (cron, systemd, shell rc, etc.)", counts["autostart_writes"])
	}
	if counts["sni_mismatches"] > 0 {
		add("%d connection(s) where the TLS SNI differs from the IP resolved by DNS (suspected domain fronting)", counts["sni_mismatches"])
	}
	if counts["exported_functions_called"] > 0 {
		add("%d exported function(s) actually called after require() -- may have triggered behavior that require alone does not reveal", counts["exported_functions_called"])
	}
	if counts["calls_type_error"] > 0 {
		add("%d call(s) failed with TypeError -- the argument shape did not match, so this is lost coverage, not a detection failure", counts["calls_type_error"])
	}
	if counts["ip_hardcode_bypass_attempts"] > 0 {
		add("%d direct connection attempt(s) to a hardcoded IP without a DNS lookup", counts["ip_hardcode_bypass_attempts"])
	}
	if counts["external_network_iocs"] > 0 {
		add("%d external destination(s) the package tried to reach: %s -- all intercepted by the sinkhole, none reached a real server", counts["external_network_iocs"], describeIOCs(externalIOCs(n.NetworkIOCs), 5))
	}
	if counts["sinkholed_requests"] > 0 {
		add("%d outbound request(s) caught by the sinkhole -- the request itself is an observed fact", counts["sinkholed_requests"])
	}
	if counts["canary_to_third_party"] > 0 {
		add("%d request(s) that sent a planted fake credential value to a destination other than its own service", counts["canary_to_third_party"])
	}
	if counts["canary_to_own_service"] > 0 {
		add("%d case(s) of a fake credential value used in an authentication request to its own service -- normal authentication pattern", counts["canary_to_own_service"])
	}
	if counts["exfil_pattern_requests"] > 0 {
		add("%d sinkhole request body or path match(es) for sensitive-data patterns -- needs manual review of what was sent and whether the destination is trusted", counts["exfil_pattern_requests"])
	}
	if counts["verified_correlation_chains"] > 0 {
		add("%d behavior chain(s) verified for time order and executing process (%d chains in total)", counts["verified_correlation_chains"], counts["correlation_chains"])
	}
	if counts["env_full_enumerations"] > 0 {
		add("%d full enumeration(s) of process.env", counts["env_full_enumerations"])
	}
	if counts["env_enum_near_network"] > 0 {
		add("%d case(s) where network activity overlaps in time with a full environment variable read (within 5 seconds)", counts["env_enum_near_network"])
	}
	if counts["eval_calls"]+counts["function_ctor_calls"] > 0 {
		add("%d eval/Function constructor call(s)", counts["eval_calls"]+counts["function_ctor_calls"])
	}
	if counts["base64_decode_then_exec"] > 0 {
		add("%d case(s) of base64-decoded output being executed directly as code", counts["base64_decode_then_exec"])
	}
	if counts["ci_env_var_checks"] > 0 {
		add("%d check(s) of environment variables used to detect CI or a sandbox", counts["ci_env_var_checks"])
	}
	// Read who and where it is, then never touched the network: what a recon
	// template does when it decides it is in a sandbox (issue #54 1-3). Weak on
	// its own -- plenty of packages read the hostname -- so it is a lead for a
	// reader, graded supplemental by the adapter, never a finding.
	if counts["host_info_reads"] > 0 && counts["sinkholed_requests"] == 0 &&
		counts["external_network_iocs"] == 0 && counts["ip_hardcode_bypass_attempts"] == 0 {
		counts["host_info_then_quiet"] = 1
		add("environment information such as host name and user was read %d time(s), then no external network activity -- may have recognized the sandbox and stopped", counts["host_info_reads"])
	}
	if counts["vm_fingerprint_file_access"] > 0 {
		add("%d access(es) to virtualization detection paths (/proc/cpuinfo etc.)", counts["vm_fingerprint_file_access"])
	}
	// A top-level probe error (no output, unreadable manifest, the probe itself
	// dying) says the probe produced no per-target result. It stays counted,
	// but the record cannot say whether package code threw, so the highlight
	// does not claim it did.
	packageThrew := counts["require_probe_errors"]
	if raw.RequireProbe.Error != "" {
		packageThrew--
	}
	if packageThrew > 0 {
		add("package code threw %d exception(s) during require()", packageThrew)
	}
	if raw.RequireProbe.Error != "" {
		add("no require() probe result (%s) -- this record cannot tell a package exception from a probe tool problem", raw.RequireProbe.Error)
	}
	if counts["bin_probe_timeouts"] > 0 {
		add("%d CLI entry point (bin) run(s) timed out even without arguments -- may be waiting for interactive input or in an infinite loop", counts["bin_probe_timeouts"])
	}
	if t.BodySampleCount > 0 && t.PIDCountAtEnd > t.PIDCountMedianDuringBody+1 {
		add("PID count after install stayed above the median during install (%.1f) at %.1f -- possible leftover processes", t.PIDCountMedianDuringBody, t.PIDCountAtEnd)
	}
	installFail := loadInstallFailure(logDir, raw.ExitCode, analysisTargetName(logDir, raw))
	if raw.ExitCode == "lifecycle_timeout" {
		add("the lifecycle script did not finish within the soft cap, so only what was observed up to then was collected")
	} else if raw.ExitCode != "0" && raw.ExitCode != "unknown" && !isInstallObservationGap(installFail) {
		// A dependency npm could not fetch, or a full disk, is not the package
		// acting; it travels as install_failure instead of as a behavior.
		add("npm install ended with a non-zero exit code (%s)", raw.ExitCode)
	}
	if rep.Typosquat.Suspected {
		add("closest popular package '%s' at edit distance %d -- suspected typosquatting", rep.Typosquat.ClosestMatch, rep.Typosquat.Distance)
	}
	if rep.Registry.DaysSincePublish != nil && *rep.Registry.DaysSincePublish < 3 {
		add("the analyzed version was published only %.1f day(s) ago", *rep.Registry.DaysSincePublish)
	}

	requireOK := false
	for _, entry := range raw.RequireProbe.Probed {
		if entry.Required {
			requireOK = true
			break
		}
	}

	observationGaps := observationGapLabels(requireProbeGaps(raw.RequireProbe.Probed))
	_, frontError := os.Stat(filepath.Join(logDir, "registry-front-unavailable.flag"))
	registryFrontUnavailable := frontError == nil
	if registryFrontUnavailable {
		observationGaps = append(observationGaps, "registry_front_unavailable")
	}
	return summaryOutput{
		StraceStatus:          raw.StraceStatus,
		RunID:                 filepath.Base(logDir),
		Package:               raw.PackageSpec,
		SandboxIdentity:       raw.SandboxIdentity,
		ExitCode:              raw.ExitCode,
		Counts:                counts,
		Highlights:            orEmpty(highlights),
		RequireProbe:          raw.RequireProbe,
		VerifiedChainDetails:  summarizeVerifiedChains(corr.Chains),
		BehaviorFlow:          buildBehaviorFlow(corr),
		BehaviorTriggers:      triggers,
		DynamicAbsence:        buildDynamicAbsence(raw.ExitCode == "0" && requireOK && len(raw.ObservabilityFailures) == 0 && !registryFrontUnavailable, counts),
		ProbeOnlyBehaviors:    orEmpty(probeOnlyBehaviors(triggers)),
		NetworkIOCs:           orEmpty(externalIOCs(n.NetworkIOCs)),
		EntryPoint:            raw.RequireProbe.EntryPoint,
		EntryPointKind:        raw.RequireProbe.EntryPointKind,
		EntryPointAttempts:    orEmpty(raw.RequireProbe.Attempts),
		CalledFunctions:       orEmpty(raw.RequireProbe.CalledFunctions),
		ModuleSweep:           orEmpty(raw.RequireProbe.ModuleSweep),
		ModuleSweepExhausted:  raw.RequireProbe.ModuleSweepBudgetExhausted,
		FallbackUsed:          raw.RequireProbe.FallbackUsed,
		FallbackLoaded:        orEmpty(raw.RequireProbe.FallbackLoaded),
		InstallSucceeded:      raw.ExitCode == "0",
		InstallFailure:        installFail,
		InstallMode:           loadInstallMode(logDir),
		RequireOrImportOK:     requireOK,
		RequireProbeGaps:      orEmpty(requireProbeGaps(raw.RequireProbe.Probed)),
		ObservationGaps:       orEmpty(observationGaps),
		Stages:                orEmpty(raw.Stages),
		ObservabilityOK:       len(raw.ObservabilityFailures) == 0,
		ObservabilityFailures: orEmpty(raw.ObservabilityFailures),
		ResourceLimitsOK:      len(raw.ResourceLimitFailures) == 0,
		ResourceLimitFailures: orEmpty(raw.ResourceLimitFailures),
	}
}

// describeIOCs renders destinations for a highlight line: the value, the port
// when one was seen, and the first request path when one was captured. Capped
// at limit entries with a "+N more" tail, because a highlight is a pointer into
// network_iocs, not a replacement for reading it.
func describeIOCs(iocs []networkIOC, limit int) string {
	parts := make([]string, 0, limit)
	for i, ioc := range iocs {
		if i == limit {
			parts = append(parts, fmt.Sprintf("+%d more", len(iocs)-limit))
			break
		}
		label := ioc.Value
		if len(ioc.Ports) > 0 {
			label += fmt.Sprintf(":%d", ioc.Ports[0])
		}
		if len(ioc.Paths) > 0 {
			label += " " + ioc.Paths[0]
		}
		parts = append(parts, label)
	}
	return strings.Join(parts, ", ")
}

func exfilPatternRequestCount(requests []sinkholedRequest) int {
	n := 0
	for _, r := range requests {
		if len(r.ExfilPatternHits) > 0 {
			n++
		}
	}
	return n
}

// Counts calls that actually completed. "rejected" and "exception" are
// failures to reach the code, not successes, and are surfaced separately in
// call_outcomes so the two failure shapes stay distinguishable.
func callOutcomeCount(called []calledFunctionEntry, outcome string) int {
	n := 0
	for _, c := range called {
		if c.Outcome == outcome {
			n++
		}
	}
	return n
}

// The TypeError share of failures is the number that says whether argument
// synthesis would buy anything: a TypeError means the call never got in.
func callErrorTypeCount(called []calledFunctionEntry, errorType string) int {
	n := 0
	for _, c := range called {
		if c.ErrorType == errorType {
			n++
		}
	}
	return n
}

func calledFunctionCount(called []calledFunctionEntry) int {
	n := 0
	for _, c := range called {
		if c.Outcome == "returned" {
			n++
		}
	}
	return n
}

// Only failures where the package's own code ran and threw. A dependency that
// did not install, a missing entry point, or browser-only code is a gap in
// what the sandbox saw and goes to require_probe_gaps instead. An entry with no
// failure_kind predates the classification and is counted as before.
func requireProbeErrorCount(probed []requireProbeEntry) int {
	n := 0
	for _, p := range probed {
		// A target the probe never ran is not a success; a load
		// that failed for the sandbox's own reason (issue #54 failure kinds other than
		// package_threw) travels as an observation gap instead of a package error.
		if (p.Error == "" && !p.Required) || (p.Error != "" && (p.FailureKind == "" || p.FailureKind == "package_threw")) {
			n++
		}
	}
	return n
}

// The analysed package's name, from whichever record has it. require-probe's
// entry is the usual source, but when npm fails it rolls the whole install
// back and the probe finds nothing (for example when a native dependency fails to
// build). The registry spec, or the name package-files.sh
// read from a local tarball's manifest, still say which package it was.
func analysisTargetName(logDir string, raw rawLogs) string {
	if len(raw.RequireProbe.Probed) > 0 && raw.RequireProbe.Probed[0].Name != "" {
		return raw.RequireProbe.Probed[0].Name
	}
	if name := registrySpecName(raw.PackageSpec); name != "" {
		return name
	}
	name, _ := readTextFile(filepath.Join(logDir, "package-name.txt"))
	return strings.TrimSpace(name)
}

// "left-pad@1.3.0" -> "left-pad", "@scope/pkg@2" -> "@scope/pkg". A path or URL
// spec has no name of its own and returns "".
func registrySpecName(spec string) string {
	spec = strings.TrimSpace(spec)
	if spec == "" || strings.HasPrefix(spec, "/") || strings.HasPrefix(spec, ".") || strings.Contains(spec, ":") {
		return ""
	}
	if strings.HasPrefix(spec, "@") {
		if at := strings.Index(spec[1:], "@"); at >= 0 {
			return spec[:at+1]
		}
		return spec
	}
	if at := strings.Index(spec, "@"); at >= 0 {
		return spec[:at]
	}
	return spec
}

func binProbeTimeoutCount(probed []binProbeEntry) int {
	n := 0
	for _, p := range probed {
		if p.TimedOut {
			n++
		}
	}
	return n
}

// behaviorTriggers counts, per decision behavior, how many of its events each
// trigger accounts for.
func behaviorTriggers(p processSignals, e envSignals, c codeSignals) map[string]map[string]int {
	out := map[string]map[string]int{}
	addHooks := func(name string, events []hookEvent) {
		for _, ev := range events {
			if out[name] == nil {
				out[name] = map[string]int{}
			}
			out[name][ev.Trigger]++
		}
	}
	addExecs := func(name string, commands []execCommand) {
		for _, cmd := range commands {
			if out[name] == nil {
				out[name] = map[string]int{}
			}
			out[name][cmd.Trigger]++
		}
	}
	addHooks("eval_calls", c.EvalCalls)
	addHooks("function_ctor_calls", c.FunctionCtorCalls)
	addHooks("sensitive_requires", c.SensitiveRequires)
	addHooks("env_full_enumerations", e.FullEnumerationEvents)
	execs := make([]hookEvent, 0, len(c.Base64DecodeThenExec))
	for _, chain := range c.Base64DecodeThenExec {
		execs = append(execs, chain.ExecEvent)
	}
	addHooks("base64_decode_then_exec", execs)
	addExecs("shell_spawns", p.ShellSpawns)
	addExecs("downloader_invocations", p.DownloaderInvocations)
	dropped := make([]execCommand, 0, len(p.DroppedThenExecuted))
	for _, d := range p.DroppedThenExecuted {
		dropped = append(dropped, d.execCommand)
	}
	addExecs("dropped_then_executed", dropped)
	addExecs("download_then_execute", p.DownloadThenExecute)
	addExecs("npm_publish_invocations", p.NpmPublishInvocations)
	return out
}

// probeOnlyBehaviors lists behaviors every one of whose events ran under a
// probe-called function. One occurrence at install or import time is enough
// to keep a behavior off this list.
func probeOnlyBehaviors(triggers map[string]map[string]int) []string {
	var out []string
	for name, byTrigger := range triggers {
		total := 0
		for _, n := range byTrigger {
			total += n
		}
		if total > 0 && byTrigger[triggerFunctionCall] == total {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func exfilValuePatternRequestCount(requests []sinkholedRequest) int {
	n := 0
	for _, r := range requests {
		if len(valuePatternHits(r.ExfilPatternHits)) > 0 {
			n++
		}
	}
	return n
}

// canaryRequestCount counts requests that carried a canary, split by whether
// any of it went to a third party. A request is counted once, on the worse
// side.
func canaryRequestCount(requests []sinkholedRequest, thirdParty bool) int {
	n := 0
	for _, r := range requests {
		if len(r.CanaryHits) == 0 {
			continue
		}
		if hasThirdPartyCanary(r.CanaryHits) == thirdParty {
			n++
		}
	}
	return n
}

type dynamicAbsence struct {
	NoExternalNetwork        bool `json:"no_external_network"`
	NoCredentialTransmission bool `json:"no_credential_transmission"`
	NoDownloadThenExecute    bool `json:"no_download_then_execute"`
	ExportedFunctionsCalled  int  `json:"exported_functions_called"`
	BinEntriesRun            int  `json:"bin_entries_run"`
}

// buildDynamicAbsence states what this run did not see, only when it saw the
// whole install and import. Coverage counts travel with it: an absence after
// calling no exported function says much less than one after calling fifty.
func buildDynamicAbsence(complete bool, counts map[string]int) *dynamicAbsence {
	if !complete {
		return nil
	}
	return &dynamicAbsence{
		NoExternalNetwork:        counts["external_network_iocs"] == 0 && counts["metadata_endpoint_iocs"] == 0,
		NoCredentialTransmission: counts["canary_to_third_party"] == 0 && counts["exfil_value_pattern_requests"] == 0,
		NoDownloadThenExecute:    counts["download_then_execute"] == 0,
		ExportedFunctionsCalled:  counts["exported_functions_called"],
		BinEntriesRun:            counts["bin_probe_count"],
	}
}
