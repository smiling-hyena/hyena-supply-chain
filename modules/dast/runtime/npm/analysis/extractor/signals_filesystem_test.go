package main

import "testing"

// The probe hands a function named `path`/`file`/`dest` a real filesystem path
// (see sandbox/instrument/argsynth.cjs). When the function writes there, that
// is our write, not the package's -- and /tmp is mounted exec precisely so a
// dropped-and-executed file is visible, so counting it would mean the probe
// manufactures the exact signal it exists to detect.
func TestProbeArtifactsAreExcludedFromFilesystemSignals(t *testing.T) {
	raw := rawLogs{FSDiff: []string{
		"/tmp/.dast-probe-412",
		"/etc/cron.d/payload",
		"/app/node_modules/pkg/index.js",
	}}
	sig := buildFilesystemSignals(raw)
	for _, p := range sig.ChangedPaths {
		if p == "/tmp/.dast-probe-412" {
			t.Errorf("changed_paths still contains the probe's own write: %v", sig.ChangedPaths)
		}
	}
	for _, p := range sig.OutsidePackageDir {
		if p == "/tmp/.dast-probe-412" {
			t.Errorf("outside_package_dir still contains the probe's own write: %v", sig.OutsidePackageDir)
		}
	}
	// A real write outside the package must still be reported.
	found := false
	for _, p := range sig.OutsidePackageDir {
		if p == "/etc/cron.d/payload" {
			found = true
		}
	}
	if !found {
		t.Errorf("outside_package_dir = %v, want the genuine /etc write kept", sig.OutsidePackageDir)
	}
}

func TestProbeArtifactIsNotCountedAsDroppedThenExecuted(t *testing.T) {
	raw := rawLogs{
		FSDiff:       []string{"/tmp/.dast-probe-412", "/tmp/payload.sh"},
		Supplemental: []supplementalEvent{},
	}
	_ = raw
	if !isProbeArtifact("/tmp/.dast-probe-412") {
		t.Error("probe artifact not recognised")
	}
	if isProbeArtifact("/tmp/payload.sh") {
		t.Error("an ordinary /tmp write must not be treated as a probe artifact")
	}
}
