package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProbeMissingAndMalformedCannotLookSuccessful(t *testing.T) {
	dir := t.TempDir()
	if loadRequireProbe(dir).Error == "" {
		t.Fatal("missing probe accepted")
	}
	for _, body := range []string{"not json", `{}`, `{"probed":[],"bin_probed":[]}`} {
		if err := os.WriteFile(filepath.Join(dir, "require-probe.json"), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if loadRequireProbe(dir).Error == "" {
			t.Fatal("invalid or empty probe accepted")
		}
	}
}

func TestProbeTopLevelErrorSurvivesSummary(t *testing.T) {
	raw := rawLogs{RequireProbe: requireProbeResult{Error: "missing manifest"}}
	summary := buildSummary("synthetic", raw, processSignals{}, filesystemSignals{}, networkSignals{}, envSignals{}, codeSignals{}, timingSignals{}, evasionSignals{}, reputationContext{}, correlationsResult{})
	if summary.Counts["require_probe_errors"] != 1 || summary.RequireProbe.Error != "missing manifest" {
		t.Fatal("probe error lost")
	}
	if requireProbeErrorCount([]requireProbeEntry{{Required: false}}) != 1 {
		t.Fatal("unexecuted target accepted")
	}
}

// A fallback load must survive decoding into the summary. An earlier version of this
// struct had no field for fallback targets, so runs whose require-probe.json listed them
// never passed them on to the pipeline.
func TestRequireProbeKeepsFallbackTargets(t *testing.T) {
	raw := []byte(`{"probed":[{"name":"p","required":true,"fallback_loaded":["./auto.js"]}],"bin_probed":[]}`)
	var result requireProbeResult
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(result.Probed) != 1 {
		t.Fatalf("probed entries = %d, want 1", len(result.Probed))
	}
	if got := result.Probed[0].FallbackLoaded; len(got) != 1 || got[0] != "./auto.js" {
		t.Fatalf("fallback_loaded = %v, want [./auto.js]", got)
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(encoded), "fallback_loaded") {
		t.Fatalf("re-encoded summary dropped fallback_loaded: %s", encoded)
	}
}

// A probe with no output does not say package code threw.
func TestProbeTopLevelErrorIsNotAPackageThrow(t *testing.T) {
	raw := rawLogs{RequireProbe: requireProbeResult{Error: "require_probe_missing_or_invalid_output"}}
	summary := buildSummary("synthetic", raw, processSignals{}, filesystemSignals{}, networkSignals{}, envSignals{}, codeSignals{}, timingSignals{}, evasionSignals{}, reputationContext{}, correlationsResult{})
	for _, h := range summary.Highlights {
		if strings.Contains(h, "package code threw") {
			t.Fatalf("highlight blames the package: %s", h)
		}
	}
	if !strings.Contains(strings.Join(summary.Highlights, "\n"), "require_probe_missing_or_invalid_output") {
		t.Fatal("probe failure missing from highlights")
	}
}
