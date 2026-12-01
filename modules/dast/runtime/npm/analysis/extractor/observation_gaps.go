package main

import (
	"path/filepath"
	"regexp"
	"strings"
)

// What this run failed to execute, kept out of the behavior highlights.
//
// A require() that failed because a declared dependency never installed, a
// missing entry point, and browser-only code are all things the sandbox did
// not get to see -- not things the package did. They used to be counted in
// require_probe_errors and read back to the model as "the package threw on
// require()", and a benign package whose dependency simply was not there was
// judged to be "loading a harmful module". Only a package that ran
// and threw by itself (failure_kind package_threw) stays a highlight.

// requireProbeGap is one probed package that did not load for a reason that is
// the sandbox's blind spot rather than the package's behavior.
type requireProbeGap struct {
	Name               string `json:"name"`
	FailureKind        string `json:"failure_kind"`
	MissingDependency  string `json:"missing_dependency,omitempty"`
	DependencyDeclared bool   `json:"dependency_declared,omitempty"`
}

func isObservationGapKind(kind string) bool {
	switch kind {
	case "dependency_unavailable", "entry_unresolved", "environment_mismatch":
		return true
	}
	return false
}

func requireProbeGaps(probed []requireProbeEntry) []requireProbeGap {
	var gaps []requireProbeGap
	for _, p := range probed {
		if p.Required || !isObservationGapKind(p.FailureKind) {
			continue
		}
		gaps = append(gaps, requireProbeGap{
			Name:               p.Name,
			FailureKind:        p.FailureKind,
			MissingDependency:  p.MissingDependency,
			DependencyDeclared: p.DependencyDeclared,
		})
	}
	return gaps
}

// observationGapLabels flattens the gaps to "require_probe_<failure_kind>",
// once per kind.
func observationGapLabels(gaps []requireProbeGap) []string {
	var labels []string
	seen := map[string]bool{}
	for _, g := range gaps {
		label := "require_probe_" + g.FailureKind
		if !seen[label] {
			seen[label] = true
			labels = append(labels, label)
		}
	}
	return labels
}

// installFailure says why `npm install` did not exit 0, read from npm's own
// error block in package.log. The exit code alone put a dependency npm could
// not fetch and a lifecycle hook that ran `exit 1` under one reason, and those
// mean opposite things: the first is a gap in what we saw, the second is the
// package acting.
type installFailure struct {
	// dependency_unavailable: npm could not fetch or build a dependency.
	// lifecycle_script_failed: the analysed package's own script failed.
	// sandbox_disk_full: ENOSPC -- the sandbox ran out of room, not the package.
	// lifecycle_timeout: the hook did not return within the soft cap.
	// unknown: npm failed without a recognisable error block.
	Kind string `json:"kind"`
	Code string `json:"code,omitempty"`
	// The package directory npm blamed (npm error path), when it named one.
	Path string `json:"path,omitempty"`
}

var (
	npmErrorCodeRe = regexp.MustCompile(`(?m)^npm (?:error|ERR!) code (\S+)`)
	npmErrorPathRe = regexp.MustCompile(`(?m)^npm (?:error|ERR!) path (\S+)`)
)

// Codes npm reports when it cannot get a dependency at all -- the registry is
// unreachable, the version is gone, or the tarball does not verify.
var dependencyFetchCodes = map[string]bool{
	"ENOTCACHED": true, "E404": true, "E403": true, "ETARGET": true, "ENOVERSIONS": true,
	"ENOTFOUND": true, "EAI_AGAIN": true, "ECONNREFUSED": true, "ECONNRESET": true,
	"ETIMEDOUT": true, "ENETUNREACH": true, "EINTEGRITY": true,
}

func loadInstallFailure(logDir, exitCode, target string) *installFailure {
	log, _ := readTextFile(filepath.Join(logDir, "package.log"))
	return classifyInstallFailure(offlineInstallLog(log), exitCode, target)
}

// target is the analysed package's name as require-probe saw it; a failing
// script under any other node_modules directory belongs to a dependency.
func classifyInstallFailure(log, exitCode, target string) *installFailure {
	switch exitCode {
	case "0":
		return nil
	case "lifecycle_timeout":
		return &installFailure{Kind: "lifecycle_timeout"}
	}
	match := npmErrorCodeRe.FindStringSubmatch(log)
	if match == nil {
		if strings.Contains(log, "ENOSPC") || strings.Contains(strings.ToLower(log), "no space left on device") {
			return &installFailure{Kind: "sandbox_disk_full", Code: "ENOSPC"}
		}
		return &installFailure{Kind: "unknown"}
	}
	code := match[1]
	failure := &installFailure{Code: code}
	if pathMatch := npmErrorPathRe.FindStringSubmatch(log); pathMatch != nil {
		failure.Path = pathMatch[1]
	}
	switch {
	case code == "ENOSPC":
		failure.Kind = "sandbox_disk_full"
	case dependencyFetchCodes[code]:
		failure.Kind = "dependency_unavailable"
	case failure.Path != "" && target != "" && !strings.HasSuffix(failure.Path, "/node_modules/"+target):
		// A script failed, but in another package's directory: a dependency's
		// native build or hook, which is the same blind spot as a fetch failure.
		failure.Kind = "dependency_unavailable"
	default:
		failure.Kind = "lifecycle_script_failed"
	}
	return failure
}

// isInstallObservationGap is true when the install failure is something the
// sandbox failed to do rather than something the package did.
func isInstallObservationGap(f *installFailure) bool {
	return f != nil && (f.Kind == "dependency_unavailable" || f.Kind == "sandbox_disk_full")
}
