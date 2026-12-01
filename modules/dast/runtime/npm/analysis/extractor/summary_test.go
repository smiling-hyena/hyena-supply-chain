package main

// This repository's extractor has no reputation stage: signals_reputation.go
// resolves domains over the live network from inside the analysis, which the
// pipeline's offline rule does not allow. buildSummary therefore takes one
// argument fewer here than the full pipeline does.

import "testing"

func TestBuildSummaryCarriesEntryPointAndFallbackInfo(t *testing.T) {
	raw := rawLogs{
		ExitCode: "0",
		RequireProbe: requireProbeResult{
			Probed: []requireProbeEntry{
				{Name: "left-pad", Required: true, EntryPoint: "lib/real.js", EntryPointKind: "fallback"},
			},
			EntryPoint:     "left-pad/lib/real.js",
			EntryPointKind: "fallback",
			FallbackUsed:   true,
			FallbackLoaded: []string{"lib/real.js"},
		},
	}
	summary := buildSummary("logs/20260101-000000-1", raw,
		processSignals{}, filesystemSignals{}, networkSignals{}, envSignals{},
		codeSignals{}, timingSignals{}, evasionSignals{}, reputationContext{}, correlationsResult{},
	)

	if summary.EntryPointKind != "fallback" {
		t.Errorf("EntryPointKind = %q, want fallback", summary.EntryPointKind)
	}
	if !summary.FallbackUsed {
		t.Error("FallbackUsed = false, want true")
	}
	if len(summary.FallbackLoaded) != 1 || summary.FallbackLoaded[0] != "lib/real.js" {
		t.Errorf("FallbackLoaded = %+v", summary.FallbackLoaded)
	}
	if !summary.InstallSucceeded {
		t.Error("InstallSucceeded = false, want true (exit code 0)")
	}
	if !summary.RequireOrImportOK {
		t.Error("RequireOrImportOK = false, want true (one probed entry required=true)")
	}
	if !summary.ObservabilityOK {
		t.Error("ObservabilityOK = false, want true (no ObservabilityFailures)")
	}
}

func TestBuildSummaryFlagsObservabilityFailures(t *testing.T) {
	raw := rawLogs{
		ExitCode:              "unknown",
		ObservabilityFailures: []string{"gvisor_trace", "tcpdump"},
	}
	summary := buildSummary("logs/x", raw,
		processSignals{}, filesystemSignals{}, networkSignals{}, envSignals{},
		codeSignals{}, timingSignals{}, evasionSignals{}, reputationContext{}, correlationsResult{},
	)
	if summary.ObservabilityOK {
		t.Error("ObservabilityOK = true, want false")
	}
	if len(summary.ObservabilityFailures) != 2 {
		t.Errorf("ObservabilityFailures = %+v", summary.ObservabilityFailures)
	}
	if summary.InstallSucceeded {
		t.Error("InstallSucceeded = true, want false (exit code unknown)")
	}
}

func TestBuildSummaryPreservesStageAttempts(t *testing.T) {
	exitCode := 124
	raw := rawLogs{
		ExitCode: "0",
		Stages: []stageAttempt{
			{Name: "install", Status: "succeeded", ExitCode: intPtr(0)},
			{Name: "require_probe", Status: "timeout", ExitCode: &exitCode},
		},
	}
	summary := buildSummary("logs/x", raw,
		processSignals{}, filesystemSignals{}, networkSignals{}, envSignals{},
		codeSignals{}, timingSignals{}, evasionSignals{}, reputationContext{}, correlationsResult{},
	)
	if len(summary.Stages) != 2 {
		t.Fatalf("Stages = %+v, want 2 entries", summary.Stages)
	}
	if summary.Stages[1].Status != "timeout" {
		t.Errorf("Stages[1].Status = %q, want timeout", summary.Stages[1].Status)
	}
}

func intPtr(i int) *int { return &i }

func TestBuildSummaryCountsCalledFunctions(t *testing.T) {
	raw := rawLogs{
		ExitCode: "0",
		RequireProbe: requireProbeResult{
			CalledFunctions: []calledFunctionEntry{
				{Time: "2026-01-01T00:00:00.000Z", Path: "index.js", Kind: "function", Outcome: "returned", Output: "PAYLOAD FIRED"},
				{Time: "2026-01-01T00:00:00.100Z", Path: "index.js.init", Kind: "function", Outcome: "exception", ErrorType: "TypeError", Error: "boom"},
				{Time: "2026-01-01T00:00:00.200Z", Path: "index.js.load", Kind: "async_function", Outcome: "rejected", ErrorType: "Error", Error: "async boom"},
			},
		},
	}
	summary := buildSummary("logs/x", raw,
		processSignals{}, filesystemSignals{}, networkSignals{}, envSignals{},
		codeSignals{}, timingSignals{}, evasionSignals{}, reputationContext{}, correlationsResult{},
	)
	if summary.Counts["exported_functions_called"] != 1 {
		t.Errorf("exported_functions_called = %d, want 1 (only the successful call)", summary.Counts["exported_functions_called"])
	}
	if len(summary.CalledFunctions) != 3 {
		t.Errorf("CalledFunctions = %+v, want every attempt preserved", summary.CalledFunctions)
	}
	// A synchronous throw and a rejected promise are different failures with
	// different fixes, so they must not collapse into one outcome.
	if summary.CalledFunctions[1].Outcome != "exception" || summary.CalledFunctions[2].Outcome != "rejected" {
		t.Errorf("outcomes = %q/%q, want exception/rejected kept distinct",
			summary.CalledFunctions[1].Outcome, summary.CalledFunctions[2].Outcome)
	}
}

func TestBuildSummaryFlagsUnverifiedResourceLimits(t *testing.T) {
	raw := rawLogs{
		ExitCode:              "unknown",
		ResourceLimitFailures: []string{"resource_limit_verify"},
	}
	summary := buildSummary("logs/x", raw,
		processSignals{}, filesystemSignals{}, networkSignals{}, envSignals{},
		codeSignals{}, timingSignals{}, evasionSignals{}, reputationContext{}, correlationsResult{},
	)
	if summary.ResourceLimitsOK {
		t.Error("ResourceLimitsOK = true, want false")
	}
	if len(summary.ResourceLimitFailures) != 1 || summary.ResourceLimitFailures[0] != "resource_limit_verify" {
		t.Errorf("ResourceLimitFailures = %+v", summary.ResourceLimitFailures)
	}
}

func TestBuildEventsIncludesOnlyFiredFunctionCalls(t *testing.T) {
	raw := rawLogs{
		RequireProbe: requireProbeResult{
			CalledFunctions: []calledFunctionEntry{
				{Time: "2026-01-01T00:00:00.000Z", Path: "index.js", Kind: "function", Outcome: "returned", Output: "PAYLOAD FIRED"},
				{Time: "2026-01-01T00:00:00.100Z", Path: "index.js.init", Kind: "function", Outcome: "exception", ErrorType: "TypeError", Error: "boom"},
				{Time: "2026-01-01T00:00:00.200Z", Path: "index.js.load", Kind: "async_function", Outcome: "rejected", ErrorType: "Error", Error: "async boom"},
			},
		},
	}
	events := buildEvents(raw)
	if len(events) != 1 {
		t.Fatalf("buildEvents returned %d events, want 1 (only the call that actually completed)", len(events))
	}
	if events[0].Source != "code" || events[0].Kind != "function_call" {
		t.Errorf("event = %+v, want source=code kind=function_call", events[0])
	}
}
