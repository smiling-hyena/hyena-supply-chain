package main

import "testing"

func execveEvent(pathname string, pid int32) traceEvent {
	ev := traceEvent{
		Time: straceStamp,
		Type: "syscall/execve",
		Data: traceData{
			Pathname: pathname,
			Argv:     []string{pathname},
			Exit:     &traceExit{Result: "0"},
		},
	}
	ev.Data.ContextData.ThreadGroupId = pid
	return ev
}

// npm unpacks the tarball after the start marker, so every file the package ships is
// in fs-diff. Pairing that with execve read "the package dropped a file and ran it"
// for packages whose own binary the sandbox simply started.
func TestShippedFilesAreNotCountedAsDropped(t *testing.T) {
	raw := rawLogs{
		FSDiff:       []string{"/app/node_modules/pkg/bin/tool.js", "/tmp/payload.sh"},
		PackageFiles: []string{"package/", "package/package.json", "package/bin/tool.js"},
		Trace: []traceEvent{
			execveEvent("/app/node_modules/pkg/bin/tool.js", 40),
			execveEvent("/tmp/payload.sh", 41),
		},
	}

	signals := buildProcessSignals(raw, nil)

	if len(signals.DroppedThenExecuted) != 1 {
		t.Fatalf("DroppedThenExecuted = %+v, want only the written payload", signals.DroppedThenExecuted)
	}
	if got := signals.DroppedThenExecuted[0].Pathname; got != "/tmp/payload.sh" {
		t.Errorf("DroppedThenExecuted[0] = %s, want /tmp/payload.sh", got)
	}
}

// Without the list -- a registry spec, an older run, or a tarball that could not be
// read -- the pairing stays as it was. A missing input must not quietly clear evidence.
func TestWithoutTheTarballListingNothingIsCleared(t *testing.T) {
	raw := rawLogs{
		FSDiff: []string{"/app/node_modules/pkg/bin/tool.js"},
		Trace:  []traceEvent{execveEvent("/app/node_modules/pkg/bin/tool.js", 40)},
	}

	if got := len(buildProcessSignals(raw, nil).DroppedThenExecuted); got != 1 {
		t.Errorf("DroppedThenExecuted = %d, want 1 when package-files.log is absent", got)
	}
}

func TestShippedMatchingIsOnWholePathSegments(t *testing.T) {
	shipped := shippedPaths([]string{"package/bin/tool.js", "./package/lib/a.js"})

	if !isShipped("/app/node_modules/pkg/bin/tool.js", shipped) {
		t.Fatal("the installed copy of a shipped file must match")
	}
	if !isShipped("/app/node_modules/pkg/lib/a.js", shipped) {
		t.Fatal("a member written as ./package/... must match too")
	}
	if isShipped("/tmp/evil-bin/tool.js", shipped) {
		t.Fatal("a different directory must not match on a partial segment")
	}
	if isShipped("/tmp/tool.js", shipped) {
		t.Fatal("a shorter path must not match a longer member")
	}
}
