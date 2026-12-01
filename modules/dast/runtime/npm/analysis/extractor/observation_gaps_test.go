package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRequireProbeErrorsCountOnlyWhatThePackageThrew(t *testing.T) {
	probed := []requireProbeEntry{
		// A declared dependency that never installed.
		{Name: "faces", Error: "Cannot find module 'coffee-script'", FailureKind: "dependency_unavailable", MissingDependency: "coffee-script", DependencyDeclared: true},
		{Name: "no-entry", Error: "declared entry point does not exist: index.js", FailureKind: "entry_unresolved"},
		{Name: "browser", Error: "window is not defined", FailureKind: "environment_mismatch"},
		{Name: "thrower", Error: "boom", FailureKind: "package_threw"},
		// Recorded before failure kinds existed: still counted, as before.
		{Name: "legacy", Error: "something"},
	}
	if got := requireProbeErrorCount(probed); got != 2 {
		t.Fatalf("require_probe_errors = %d, want 2 (package_threw + legacy)", got)
	}
	gaps := requireProbeGaps(probed)
	if len(gaps) != 3 {
		t.Fatalf("gaps = %+v, want the three sandbox-side failures", gaps)
	}
	if gaps[0].MissingDependency != "coffee-script" || !gaps[0].DependencyDeclared {
		t.Fatalf("first gap lost the missing dependency: %+v", gaps[0])
	}
	labels := observationGapLabels(append(gaps, gaps[0]))
	want := []string{"require_probe_dependency_unavailable", "require_probe_entry_unresolved", "require_probe_environment_mismatch"}
	if len(labels) != len(want) {
		t.Fatalf("labels = %v, want %v", labels, want)
	}
	for i := range want {
		if labels[i] != want[i] {
			t.Fatalf("labels = %v, want %v", labels, want)
		}
	}
}

func TestRequireProbeGapsSkipsLoadedPackages(t *testing.T) {
	probed := []requireProbeEntry{{Name: "ok", Required: true, FailureKind: "dependency_unavailable"}}
	if gaps := requireProbeGaps(probed); len(gaps) != 0 {
		t.Fatalf("a package that loaded is not a gap: %+v", gaps)
	}
}

func TestRequestedRegistryFrontFailureIsObservationGap(t *testing.T) {
	logDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(logDir, "registry-front-unavailable.flag"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	summary := buildSummary(logDir, rawLogs{ExitCode: "0"}, processSignals{}, filesystemSignals{}, networkSignals{}, envSignals{}, codeSignals{}, timingSignals{}, evasionSignals{}, reputationContext{}, correlationsResult{})
	if len(summary.ObservationGaps) != 1 || summary.ObservationGaps[0] != "registry_front_unavailable" {
		t.Fatalf("observation gaps = %v", summary.ObservationGaps)
	}
	if summary.DynamicAbsence != nil {
		t.Fatalf("unavailable relay produced dynamic absence: %+v", summary.DynamicAbsence)
	}
}

func TestClassifyInstallFailure(t *testing.T) {
	cases := []struct {
		name, log, exit, target, kind, code string
	}{
		{"success", "", "0", "x", "", ""},
		{"timeout", "", "lifecycle_timeout", "x", "lifecycle_timeout", ""},
		{"offline dependency", "npm error code ENOTCACHED\nnpm error request to https://registry.npmjs.org/coffee-script failed", "1", "faces", "dependency_unavailable", "ENOTCACHED"},
		{"old npm format", "npm ERR! code E404\nnpm ERR! 404 Not Found", "1", "x", "dependency_unavailable", "E404"},
		{"disk full", "npm error code ENOSPC\nnpm error syscall write", "1", "x", "sandbox_disk_full", "ENOSPC"},
		{"own hook", "npm error code 1\nnpm error path /app/node_modules/evil\nnpm error command failed", "1", "evil", "lifecycle_script_failed", "1"},
		{"dependency build", "npm error code 1\nnpm error path /app/node_modules/opencv\nnpm error command failed", "1", "faces", "dependency_unavailable", "1"},
		{"no error block", "something odd", "1", "x", "unknown", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := classifyInstallFailure(c.log, c.exit, c.target)
			if c.kind == "" {
				if got != nil {
					t.Fatalf("got %+v, want nil", got)
				}
				return
			}
			if got == nil || got.Kind != c.kind || got.Code != c.code {
				t.Fatalf("got %+v, want kind=%s code=%s", got, c.kind, c.code)
			}
		})
	}
}

func TestRegistrySpecName(t *testing.T) {
	cases := map[string]string{
		"faces@0.0.3":          "faces",
		"left-pad":             "left-pad",
		"@scope/pkg@2.0.0":     "@scope/pkg",
		"@scope/pkg":           "@scope/pkg",
		"/samples/x-1.0.0.tgz": "",
		"file:../x":            "",
		"https://x/y.tgz":      "",
	}
	for spec, want := range cases {
		if got := registrySpecName(spec); got != want {
			t.Errorf("registrySpecName(%q) = %q, want %q", spec, got, want)
		}
	}
}

// A dependency's node-gyp build fails, npm
// rolls the install back, and require-probe found nothing -- so the target
// name has to come from elsewhere, or a dependency's build failure reads as
// the package's own hook failing.
func TestTargetNameSurvivesARolledBackInstall(t *testing.T) {
	dir := t.TempDir()
	log := "npm error code 1\nnpm error path /app/node_modules/opencv\nnpm error command failed\n"

	registry := rawLogs{PackageSpec: "faces@0.0.3"}
	if got := classifyInstallFailure(log, "1", analysisTargetName(dir, registry)); got.Kind != "dependency_unavailable" {
		t.Fatalf("registry spec: got %+v, want dependency_unavailable", got)
	}

	if err := os.WriteFile(filepath.Join(dir, "package-name.txt"), []byte("faces\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sample := rawLogs{PackageSpec: "/samples/abc-faces-0.0.3.tgz"}
	if got := classifyInstallFailure(log, "1", analysisTargetName(dir, sample)); got.Kind != "dependency_unavailable" {
		t.Fatalf("local tarball: got %+v, want dependency_unavailable", got)
	}
}

func TestInstallObservationGap(t *testing.T) {
	if isInstallObservationGap(nil) {
		t.Fatal("nil is not a gap")
	}
	if !isInstallObservationGap(&installFailure{Kind: "dependency_unavailable"}) {
		t.Fatal("an unfetchable dependency is a gap")
	}
	if isInstallObservationGap(&installFailure{Kind: "lifecycle_script_failed"}) {
		t.Fatal("the package's own failing hook is behavior, not a gap")
	}
}
