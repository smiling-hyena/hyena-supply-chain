package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

const straceStamp = "2026-09-11T01:00:00Z"

func straceLine(record, args string) string {
	return "I0911 01:00:00.000001 10 strace.go:570] [ 2: 3] node " + record + " " + args
}

func mustParse(t *testing.T, line string) supplementalEvent {
	t.Helper()
	e, keep, err := parseSupplemental(line, straceStamp)
	if err != nil || !keep {
		t.Fatalf("%s: keep=%v err=%v", line, keep, err)
	}
	return e
}

func TestStageBoundariesAndLateActivity(t *testing.T) {
	resolve := buildStageResolver([]stageAttempt{
		{Name: "require_probe", StartedAt: "2026-09-11T01:00:10Z", EndedAt: "2026-09-11T01:00:20Z"},
		{Name: "install", StartedAt: "2026-09-11T01:00:00Z", EndedAt: "2026-09-11T01:00:05Z", Status: "timeout"},
	})
	for stamp, want := range map[string]string{
		"2026-09-11T00:59:59Z": "pre_stages",
		"2026-09-11T01:00:07Z": "install",
		"2026-09-11T01:00:10Z": "require_probe",
		"2026-09-11T01:00:21Z": "post_stages",
		"bad":                  "unknown",
	} {
		if got := resolve(stamp); got != want {
			t.Errorf("%s: %s != %s", stamp, got, want)
		}
	}
	if buildStageResolver(nil)("2026-09-11T01:00:00Z") != "unknown" {
		t.Fatal("missing stages must be unknown")
	}
}

func TestSupplementalFormatsAndAttempts(t *testing.T) {
	cases := []struct {
		args     string
		kind     string
		absolute bool
		seconds  float64
		mode     uint32
	}{
		{"nanosleep(0x123 {Sec: 2, NSec: 500000000}, 0x0)", "sleep_request", false, 2.5, 0},
		{"clock_nanosleep(0x1, 0x0, 0x123 {sec=3 nsec=0}, 0x0)", "sleep_request", false, 3, 0},
		{"clock_nanosleep(0x1, 0x1, 0x123 {sec=98765 nsec=0}, 0x0)", "sleep_request", true, 0, 0},
		{"chmod(0x123 /tmp/payload with space, 0x1ed)", "chmod_attempt", false, 0, 0755},
		{"chmod(0x123 /tmp/payload with space, 0o755)", "chmod_attempt", false, 0, 0755},
		{"chmod(0x123 /tmp/payload, S_ISUID|0o755)", "chmod_attempt", false, 0, 04755},
		{"fchmod(0x3 /tmp/payload, 0x1ed)", "chmod_attempt", false, 0, 0755},
		{"fchmodat(AT_FDCWD /app, 0x123 relative path, 0x1ed)", "chmod_attempt", false, 0, 0755},
	}
	for _, tc := range cases {
		e := mustParse(t, straceLine("E", tc.args))
		if e.Kind != tc.kind {
			t.Fatalf("%s: kind %s", tc.args, e.Kind)
		}
		if e.Absolute != tc.absolute {
			t.Fatalf("%s: absolute flag", tc.args)
		}
		if tc.absolute && e.RequestedSeconds != nil {
			t.Fatalf("%s: deadline mislabeled as duration", tc.args)
		}
		if tc.seconds > 0 && (e.RequestedSeconds == nil || *e.RequestedSeconds != tc.seconds) {
			t.Fatalf("%s: duration", tc.args)
		}
		if tc.mode > 0 && (e.Mode == nil || *e.Mode != tc.mode) {
			t.Fatalf("%s: mode", tc.args)
		}
	}
	if _, _, err := parseSupplemental(straceLine("E", "nanosleep(bad)"), straceStamp); err == nil {
		t.Fatal("malformed timespec")
	}
}

// One minute or more is this project's evasion line. It must come from the
// request itself, and an absolute deadline is never a duration.
func TestLongSleepClassification(t *testing.T) {
	if got := mustParse(t, straceLine("E", "clock_nanosleep(0x0, 0x0, 0x1 {sec=59 nsec=999999999}, 0x0)")).Kind; got != "sleep_request" {
		t.Fatalf("just under a minute: %s", got)
	}
	long := mustParse(t, straceLine("E", "clock_nanosleep(0x0, 0x0, 0x1 {sec=60 nsec=0}, 0x0)"))
	if long.Kind != "long_sleep_request" || *long.RequestedSeconds != 60 {
		t.Fatalf("at a minute: %+v", long)
	}
	if got := mustParse(t, straceLine("E", "clock_nanosleep(0x0, 0x1, 0x1 {sec=99999 nsec=0}, 0x0)")).Kind; got != "sleep_request" {
		t.Fatalf("absolute deadline must not be a long sleep: %s", got)
	}
}

// Exit records are what separate a request from what actually happened.
func TestExitRecordsCarryOutcome(t *testing.T) {
	slept := mustParse(t, straceLine("X", "clock_nanosleep(0x0, 0x0, 0x1 {sec=7 nsec=0}, 0x2 {sec=7 nsec=0}) = 0 (0x0) (7.00066892s)"))
	if slept.Kind != "sleep_completed" || slept.ElapsedSeconds == nil || *slept.ElapsedSeconds < 7 {
		t.Fatalf("sleep completion: %+v", slept)
	}
	if slept.Succeeded == nil || !*slept.Succeeded {
		t.Fatal("successful sleep must report success")
	}
	// runsc prints elapsed time as a Go duration, so a minute-plus sleep never
	// arrives as plain seconds.
	long := mustParse(t, straceLine("X", "clock_nanosleep(0x0, 0x0, 0x1 {sec=65 nsec=0}, 0x2 {sec=65 nsec=0}) = 0 (0x0) (1m5.001006993s)"))
	if long.ElapsedSeconds == nil || *long.ElapsedSeconds < 65 || *long.ElapsedSeconds > 66 {
		t.Fatalf("minute-plus duration: %+v", long.ElapsedSeconds)
	}
	cut := mustParse(t, straceLine("X", "clock_nanosleep(0x0, 0x0, 0x1 {sec=300 nsec=0}, 0x2) = -1 errno=516 (interrupted by signal) (9.379294246s)"))
	if cut.Succeeded == nil || *cut.Succeeded || cut.Errno != "516" {
		t.Fatalf("interrupted sleep: %+v", cut)
	}
	if cut.ElapsedSeconds == nil || *cut.ElapsedSeconds > 10 {
		t.Fatalf("requested 300s but only slept 9.4s: %+v", cut.ElapsedSeconds)
	}
	done := mustParse(t, straceLine("X", "fchmodat(AT_FDCWD /app, 0x1 /tmp/payload, 0o600) = 0 (0x0) (5.381µs)"))
	if done.Kind != "chmod_result" || done.Path != "/tmp/payload" || *done.Mode != 0600 {
		t.Fatalf("chmod result: %+v", done)
	}
	if done.Succeeded == nil || !*done.Succeeded {
		t.Fatal("chmod success")
	}
	denied := mustParse(t, straceLine("X", "chmod(0x1 /tmp/payload, 0o755) = -1 errno=1 (operation not permitted) (3.4µs)"))
	if denied.Succeeded == nil || *denied.Succeeded {
		t.Fatal("denied chmod must not count as applied")
	}
	if count := chmodSuccessCount([]supplementalEvent{done, denied}); count != 1 {
		t.Fatalf("success count %d", count)
	}
}

func TestHarnessSleepDoesNotHidePackageSleep(t *testing.T) {
	// PID 1 running a bare `sleep <n>` is the keepalive by construction:
	// sandbox/entrypoint.sh ends with `exec sleep <n>`, and nothing a package
	// does can take that slot -- lifecycle scripts run as children of the
	// entrypoint shell, and the exec only happens once npm install has returned.
	// The duration is therefore not evidence and must not be matched on.
	duration := 300.0
	trace := []traceEvent{{Time: straceStamp, Type: "syscall/execve", Data: traceData{ContextData: traceContextData{ThreadGroupId: 1}, Pathname: "/usr/bin/sleep", Argv: []string{"sleep", "300"}}}}
	e := supplementalEvent{Time: straceStamp, Pid: 1, Kind: "long_sleep_request", RequestedSeconds: &duration}
	if !isHarnessSyscall(e, trace) {
		t.Fatal("PID 1 keepalive must be identified")
	}

	// The regression this test now pins. The exemption used to require
	// argv[1] == "300"; raising entrypoint.sh's keepalive to 900 silently
	// stopped it matching, and the harness's own sleep was reported as a
	// malicious long sleep on every run.
	longer := 900.0
	trace[0].Data.Argv = []string{"sleep", "900"}
	e.RequestedSeconds = &longer
	if !isHarnessSyscall(e, trace) {
		t.Fatal("the keepalive must stay exempt when its duration changes")
	}

	// What actually separates the keepalive from a package sleep is the pid.
	// A sleep the package started and orphaned is reparented to 1 but never
	// *is* pid 1, so it stays visible.
	e.RequestedSeconds = &duration
	e.Pid = 20
	trace[0].Data.ContextData.ThreadGroupId = 20
	trace[0].Data.ContextData.ParentThreadGroupId = 1
	trace[0].Data.Argv = []string{"sleep", "300"}
	if isHarnessSyscall(e, trace) {
		t.Fatal("orphan package sleep must remain visible")
	}
}

func TestHarnessChmodOnlyBeforeNpm(t *testing.T) {
	mode := uint32(0600)
	trace := []traceEvent{{Time: straceStamp, Type: "syscall/execve", Data: traceData{ContextData: traceContextData{ThreadGroupId: 2, ParentThreadGroupId: 1}, Pathname: "/usr/bin/chmod", Argv: []string{"chmod", "600", "/home/dev/.aws/credentials"}}}}
	e := supplementalEvent{Time: straceStamp, Pid: 2, Syscall: "chmod", Path: "/home/dev/.aws/credentials", Mode: &mode}
	if !isHarnessSyscall(e, trace) {
		t.Fatal("canary chmod")
	}
	e.Syscall = "fchmodat"
	if !isHarnessSyscall(e, trace) {
		t.Fatal("coreutils canary fchmodat")
	}
	trace = append(trace, traceEvent{Time: straceStamp, Type: "syscall/execve", Data: traceData{Argv: []string{"node", "/usr/local/bin/npm"}}})
	if isHarnessSyscall(e, trace) {
		t.Fatal("post-start chmod must remain visible")
	}
}

// npm chmods every declared bin while installing. That is the installer's own
// bookkeeping; the same path touched by any other process is not.
func TestInstallerBinLinkIsLabelledNotDropped(t *testing.T) {
	snapshot := []packageSnapshotEntry{{
		Path:    "/app/node_modules/pkg/package.json",
		Content: json.RawMessage(`{"name":"pkg","bin":{"tool":"cli.js"}}`),
	}}
	bins := declaredBinPaths(snapshot)
	if !bins["/app/node_modules/pkg/cli.js"] {
		t.Fatalf("declared bin paths: %v", bins)
	}
	mode := uint32(0755)
	npm := []traceEvent{{Time: straceStamp, Type: "syscall/execve", Data: traceData{ContextData: traceContextData{ThreadGroupId: 5}, Pathname: "/usr/local/bin/npm", Argv: []string{"npm", "install"}}}}
	e := supplementalEvent{Time: straceStamp, Pid: 5, Kind: "chmod_attempt", Path: "/app/node_modules/pkg/cli.js", Mode: &mode}
	if !isInstallerBinLink(e, npm, bins) {
		t.Fatal("npm's own bin chmod must be labelled")
	}
	payload := []traceEvent{{Time: straceStamp, Type: "syscall/execve", Data: traceData{ContextData: traceContextData{ThreadGroupId: 5}, Pathname: "/bin/sh", Argv: []string{"sh", "-c", "chmod +x cli.js"}}}}
	if isInstallerBinLink(e, payload, bins) {
		t.Fatal("the same path from another process must stay visible")
	}
	other := uint32(04755)
	e.Mode = &other
	if isInstallerBinLink(e, npm, bins) {
		t.Fatal("setuid on a bin is not routine bookkeeping")
	}
}

func TestTraceOccurrenceAndSupplementalEvidence(t *testing.T) {
	dir := t.TempDir()
	ts, _ := time.Parse(time.RFC3339, straceStamp)
	event := map[string]any{"time": "2026-09-11T01:10:00Z", "type": "syscall/execve", "data": map[string]any{"contextData": map[string]any{"timeNs": strconv.FormatInt(ts.UnixNano(), 10)}, "exit": map[string]string{"result": "0"}}}
	b, _ := json.Marshal(event)
	os.WriteFile(filepath.Join(dir, "gvisor-trace.json"), b, 0600)
	traces := loadTraceEvents(dir)
	if len(traces) != 1 || traces[0].Time != straceStamp {
		t.Fatal("must use occurrence rather than receipt")
	}
	record := map[string]string{"time": straceStamp, "line": straceLine("E", "nanosleep({Sec: 3, NSec: 0}, 0x0)"), "source_file": "boot.log"}
	b, _ = json.Marshal(record)
	os.WriteFile(filepath.Join(dir, "gvisor-strace.jsonl"), append(b, '\n'), 0600)
	writeCollectorStatus(t, dir, true)
	raw := loadRawLogs(dir)
	if !raw.StraceStatus.ok() || len(sleepRequests(raw)) != 1 {
		t.Fatalf("sleep signal missing: %+v", raw.StraceStatus)
	}
	events := buildEvents(raw)
	if len(events) != 2 || events[1].Stage != "unknown" {
		t.Fatalf("timeline: %+v", events)
	}
	os.WriteFile(filepath.Join(dir, "gvisor-strace.jsonl"), []byte("broken\n"), 0600)
	raw = loadRawLogs(dir)
	if raw.StraceStatus.ParseErrors != 1 || len(raw.ObservabilityFailures) == 0 {
		t.Fatal("parse failure hidden")
	}
}

// A readable archive is not evidence of collection. A collector that fails
// after creating its output must never read back as "nothing happened".
func TestCollectionFailureIsNotSilence(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "gvisor-strace.jsonl"), nil, 0600)
	raw := loadRawLogs(dir)
	if raw.StraceStatus.ok() {
		t.Fatal("missing collector status must not read as collected")
	}
	if raw.StraceStatus.Error == "" || !containsStr(raw.ObservabilityFailures, "gvisor_strace_incomplete") {
		t.Fatalf("failure not surfaced: %+v", raw.StraceStatus)
	}
	writeCollectorStatus(t, dir, false)
	raw = loadRawLogs(dir)
	if raw.StraceStatus.Collected || raw.StraceStatus.Error == "" {
		t.Fatalf("reported failure ignored: %+v", raw.StraceStatus)
	}
	writeCollectorStatus(t, dir, true)
	raw = loadRawLogs(dir)
	if raw.StraceStatus.ok() || raw.StraceStatus.Error == "" {
		t.Fatalf("empty archive must not read as a clean run: %+v", raw.StraceStatus)
	}
}

// One failure noticed by two writers is still one failure.
func TestObservabilityFailuresAreDeduped(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "observability-failed.flag"), []byte("gvisor_strace_collect\ngvisor_strace_collect\n"), 0600)
	raw := loadRawLogs(dir)
	seen := 0
	for _, f := range raw.ObservabilityFailures {
		if f == "gvisor_strace_collect" {
			seen++
		}
	}
	if seen != 1 {
		t.Fatalf("duplicate failures: %v", raw.ObservabilityFailures)
	}
}

func writeCollectorStatus(t *testing.T, dir string, ok bool) {
	t.Helper()
	b, _ := json.Marshal(collectorStatus{OK: ok, Action: "collect", MatchedFiles: 1, Error: "collector said no"})
	if err := os.WriteFile(filepath.Join(dir, "gvisor-strace-status.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestNestedSignalLabels(t *testing.T) {
	signal := map[string]any{"commands": []any{map[string]any{"time": "2026-09-11T01:00:00Z"}}, "count": 3}
	labelSignalTimes(signal, func(string) string { return "install" })
	if signal["commands"].([]any)[0].(map[string]any)["stage"] != "install" {
		t.Fatal("nested label missing")
	}
}
