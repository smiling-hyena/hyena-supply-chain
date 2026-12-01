package main

import "testing"

// hook.cjs is loaded into every Node process in the sandbox, including our own
// require-probe. Without separating the two, the probe's own work is reported
// as the analyzed package's behavior -- and require-probe.js requires
// child_process for its own use, so `sensitive_requires` fired on every run of
// every package, benign or not.
func TestProbeRequireOfChildProcessIsNotThePackageLoadingIt(t *testing.T) {
	// A require is intercepted at Module._load, so caller_file is always Node's
	// loader and the file that asked is parent_module. This is the shape
	// a real run produces.
	raw := rawLogs{PackageSpec: "evil@1.0.0", CodeExec: []hookEvent{
		{Type: "require", Specifier: "child_process", CallerFile: "node:internal/modules/cjs/loader",
			CallerInternal: true, ParentModule: "/instrument/require-probe.js", Pid: 7},
		{Type: "require", Specifier: "net", CallerFile: "node:internal/modules/cjs/loader",
			CallerInternal: true, ParentModule: "/app/node_modules/evil/index.js", Pid: 7},
	}}
	sig := buildCodeSignals(raw)

	if len(sig.SensitiveRequires) != 1 {
		t.Fatalf("want only the package's own sensitive require, got %d: %+v",
			len(sig.SensitiveRequires), sig.SensitiveRequires)
	}
	if sig.SensitiveRequires[0].Specifier != "net" {
		t.Errorf("wrong require kept: %+v", sig.SensitiveRequires[0])
	}
	// The module list itself is bookkeeping, not a decision signal: a module the
	// probe loaded is still evidence of what the package pulls in.
	if len(sig.Requires) != 2 {
		t.Errorf("require bookkeeping must keep both rows, got %d", len(sig.Requires))
	}
	if sig.HarnessEventsExcluded != 1 {
		t.Errorf("the dropped sensitive require must be counted, got %d", sig.HarnessEventsExcluded)
	}
}

func TestProbeDynamicCodeIsNotThePackageEvaluating(t *testing.T) {
	raw := rawLogs{PackageSpec: "evil@1.0.0", CodeExec: []hookEvent{
		{Type: "eval", Source: "probe internals", CallerFile: "/instrument/call-exec.cjs", Pid: 7},
		{Type: "function_ctor", CallerFile: "/instrument/argsynth.cjs", Pid: 7},
		{Type: "eval", Source: "atob(payload)", CallerFile: "/app/node_modules/evil/index.js", Pid: 7},
	}}
	sig := buildCodeSignals(raw)

	if len(sig.EvalCalls) != 1 || sig.EvalCalls[0].Source != "atob(payload)" {
		t.Errorf("only the package's eval must survive, got %+v", sig.EvalCalls)
	}
	if len(sig.FunctionCtorCalls) != 0 {
		t.Errorf("the probe's Function() must not be reported: %+v", sig.FunctionCtorCalls)
	}
	if sig.HarnessEventsExcluded != 2 {
		t.Errorf("excluded count must be reported, got %d", sig.HarnessEventsExcluded)
	}
}

// A Node frame with no package origin or process lineage remains unknown.
func TestNodeInternalCallerWithoutOriginIsUnknown(t *testing.T) {
	raw := rawLogs{CodeExec: []hookEvent{
		{Type: "eval", Source: "payload", CallerFile: "node:internal/modules/cjs/loader", CallerInternal: true, Pid: 7},
	}}
	sig := buildCodeSignals(raw)
	if len(sig.EvalCalls) != 0 || sig.OtherOwnerEvents[ownerUnknown]["eval"] != 1 {
		t.Errorf("unattributed internal eval = %+v", sig)
	}
}

func TestProbeEnvReadsAreNotThePackageReadingEnv(t *testing.T) {
	raw := rawLogs{PackageSpec: "evil@1.0.0", EnvAccess: []hookEvent{
		{Type: "enumerate", Count: 40, CallerFile: "/instrument/require-probe.js", Pid: 7},
		{Type: "get", Key: "PATH", CallerFile: "/instrument/batch-runner.cjs", Pid: 7},
		{Type: "enumerate", Count: 40, CallerFile: "/app/node_modules/evil/index.js", Pid: 7},
		{Type: "get", Key: "AWS_SECRET_ACCESS_KEY", CallerFile: "/app/node_modules/evil/index.js", Pid: 7},
	}}
	sig := buildEnvSignals(raw, nil)

	if len(sig.FullEnumerationEvents) != 1 {
		t.Errorf("only the package's enumeration must survive, got %+v", sig.FullEnumerationEvents)
	}
	if _, ok := sig.KeyAccessCounts["PATH"]; ok {
		t.Errorf("the probe's own env read must not be counted: %+v", sig.KeyAccessCounts)
	}
	if sig.KeyAccessCounts["AWS_SECRET_ACCESS_KEY"] != 1 {
		t.Errorf("the package's env read must be counted: %+v", sig.KeyAccessCounts)
	}
	if sig.HarnessEventsExcluded != 2 {
		t.Errorf("excluded count must be reported, got %d", sig.HarnessEventsExcluded)
	}
}

// An event with no caller stays visible outside the package decision count.
func TestUnattributedEventIsKeptSeparately(t *testing.T) {
	raw := rawLogs{EnvAccess: []hookEvent{{Type: "enumerate", Count: 40, Pid: 7}}}
	sig := buildEnvSignals(raw, nil)
	if len(sig.FullEnumerationEvents) != 0 || sig.OtherOwnerEvents[ownerUnknown]["enumerate"] != 1 {
		t.Errorf("unattributed enumeration = %+v", sig)
	}
}
