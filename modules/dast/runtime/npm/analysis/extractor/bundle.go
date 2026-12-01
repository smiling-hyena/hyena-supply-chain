package main

import (
	"os"
	"path/filepath"
	"strings"
)

type rawLogs struct {
	LogDir                string
	Trace                 []traceEvent
	Supplemental          []supplementalEvent
	StraceStatus          straceStatus
	DNS                   []dnsEvent
	Netsim                []netsimEvent
	Resource              []resourceSample
	EnvAccess             []hookEvent
	CodeExec              []hookEvent
	NetAccess             []hookEvent
	PackageSnapshot       []packageSnapshotEntry
	StaticScan            staticScanResult
	RequireProbe          requireProbeResult
	FSDiff                []string
	PackageFiles          []string
	ExitCode              string
	PackageSpec           string
	NetworkInfo           networkInfo
	Stages                []stageAttempt
	ObservabilityFailures []string
	ResourceLimitFailures []string
	SandboxIdentity       sandboxIdentity
}

func loadRawLogs(logDir string) rawLogs {
	pkgSpec, _ := readTextFile(logDir + "/package.txt")
	raw := rawLogs{
		LogDir:                logDir,
		Trace:                 loadTraceEvents(logDir),
		DNS:                   loadDNSLog(logDir),
		Netsim:                loadNetsim(logDir),
		Resource:              loadResource(logDir),
		EnvAccess:             loadEnvAccess(logDir),
		CodeExec:              loadCodeExec(logDir),
		NetAccess:             loadNetAccess(logDir),
		PackageSnapshot:       loadPackageSnapshot(logDir),
		StaticScan:            loadStaticScan(logDir),
		RequireProbe:          loadRequireProbe(logDir),
		FSDiff:                loadFSDiff(logDir),
		PackageFiles:          loadPackageFiles(logDir),
		ExitCode:              loadExitCode(logDir),
		PackageSpec:           trimTrailingNewline(pkgSpec),
		NetworkInfo:           loadNetworkInfo(logDir),
		Stages:                loadStages(logDir),
		ObservabilityFailures: loadObservabilityFailures(logDir),
		ResourceLimitFailures: loadResourceLimitFailures(logDir),
	}
	identity, identityOK := loadSandboxIdentity(logDir)
	if !identityOK {
		// Older runs have neither file and retain their original /app layout.
		// A newer run that mounted its own passwd file but lost its identity
		// cannot safely use the fixed-path attribution rules.
		if _, err := os.Stat(filepath.Join(logDir, "passwd")); err == nil {
			raw.ObservabilityFailures = append(raw.ObservabilityFailures, "sandbox_identity_missing_or_invalid")
		}
	}
	if identityOK {
		normalizeSandboxPaths(&raw, identity)
	}
	raw.Supplemental, raw.StraceStatus = loadSupplemental(logDir, raw.Trace, raw.Stages, raw.PackageSnapshot)
	if identityOK {
		normalizeSandboxPaths(&raw, identity)
		raw.SandboxIdentity = identity
	}
	annotateNetworkActors(&raw)
	// New runs require a completed drain and an actual syscall, not just a bound socket.
	if _, exists := readTextFile(logDir + "/container-id.txt"); exists {
		stopped, observed, lost := false, false, false
		for _, event := range raw.Trace {
			if event.Type == "collector/stop" && event.Error == "" {
				stopped = true
			}
			if strings.HasPrefix(event.Type, "syscall/") {
				observed = true
			}
			if event.Error != "" || event.Dropped > 0 {
				lost = true
			}
		}
		if lost {
			raw.ObservabilityFailures = append(raw.ObservabilityFailures, "gvisor_trace_loss")
		}
		if !stopped || !observed {
			raw.ObservabilityFailures = append(raw.ObservabilityFailures, "gvisor_trace_incomplete")
		}
	}
	if !raw.StraceStatus.ok() {
		raw.ObservabilityFailures = append(raw.ObservabilityFailures, "gvisor_strace_incomplete")
	}
	// run.sh and the collector both record a failed collection; one cause is one
	// failure, however many writers noticed it.
	raw.ObservabilityFailures = dedupe(raw.ObservabilityFailures)
	return raw
}

func dedupe(values []string) []string {
	seen := map[string]bool{}
	out := values[:0]
	for _, v := range values {
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func trimTrailingNewline(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}
