package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSandboxIdentityNormalizesAttributionPaths(t *testing.T) {
	logDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(logDir, "sandbox-identity.json"),
		[]byte(`{"username":"ubuntu","home":"/home/ubuntu","workdir":"/workspace"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	identity, ok := loadSandboxIdentity(logDir)
	if !ok {
		t.Fatal("valid sandbox identity not loaded")
	}
	raw := rawLogs{
		Trace: []traceEvent{{
			RawData: json.RawMessage(`{"contextData":{"cwd":"/workspace"},"pathname":"/workspace/node_modules/target/index.js"}`),
			Data: traceData{
				ContextData: traceContextData{ThreadGroupId: 7, Cwd: "/workspace"},
				Pathname:    "/workspace/node_modules/target/index.js",
				Argv:        []string{"node", "/workspace/node_modules/target/index.js", `const marker = "/workspace/payload"`},
				Envv:        []string{"HOME=/home/ubuntu"},
			},
		}},
		CodeExec: []hookEvent{{
			Type: "eval", CallerFile: "/workspace/node_modules/target/index.js",
			Source: `const marker = "/workspace/payload"`,
		}},
		PackageSnapshot: []packageSnapshotEntry{{Path: "/workspace/node_modules/target/package.json"}},
		FSDiff:          []string{"/home/ubuntu/.aws/credentials"},
	}
	normalizeSandboxPaths(&raw, identity)
	if got := raw.PackageSnapshot[0].Path; got != "/app/node_modules/target/package.json" {
		t.Fatalf("package path = %q", got)
	}
	if got := raw.FSDiff[0]; got != "/home/dev/.aws/credentials" {
		t.Fatalf("home path = %q", got)
	}
	if identity.Workdir != "/workspace" {
		t.Fatalf("raw identity changed: %+v", identity)
	}
	if got := raw.Trace[0].Data.ContextData.ThreadGroupId; got != 7 {
		t.Fatalf("parsed trace PID lost: %d", got)
	}
	if got := raw.Trace[0].Data.Pathname; got != "/app/node_modules/target/index.js" {
		t.Fatalf("parsed trace path = %q", got)
	}
	if got := raw.Trace[0].Data.Argv[2]; got != `const marker = "/workspace/payload"` {
		t.Fatalf("code argument changed: %q", got)
	}
	if got := raw.Trace[0].Data.Envv[0]; got != "HOME=/home/dev" {
		t.Fatalf("home environment path = %q", got)
	}
	if got := string(raw.Trace[0].RawData); got != `{"contextData":{"cwd":"/workspace"},"pathname":"/workspace/node_modules/target/index.js"}` {
		t.Fatalf("raw trace changed: %s", got)
	}
	if got := raw.CodeExec[0].CallerFile; got != "/app/node_modules/target/index.js" {
		t.Fatalf("hook caller path = %q", got)
	}
	if got := raw.CodeExec[0].Source; got != `const marker = "/workspace/payload"` {
		t.Fatalf("package source changed: %q", got)
	}
}

func TestSandboxIdentityRejectsUnexpectedMapping(t *testing.T) {
	logDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(logDir, "sandbox-identity.json"),
		[]byte(`{"username":"ubuntu","home":"/home/ubuntu","workdir":"/tmp"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := loadSandboxIdentity(logDir); ok {
		t.Fatal("unrecognized workdir accepted")
	}
}

func TestSandboxIdentityOnlyRewritesPathPrefix(t *testing.T) {
	identity := sandboxIdentity{Username: "worker", Home: "/home/analyst", Workdir: "/code"}
	for _, path := range []string{"/tmp/code/payload", "/tmp/home/analyst/key", "/code-other/file"} {
		if got := identity.normalizePath(path); got != path {
			t.Fatalf("unrelated path %q changed to %q", path, got)
		}
	}
}

func TestNewSandboxMissingOrInvalidIdentityIsObservationFailure(t *testing.T) {
	for _, identity := range []string{"", `{"username":"worker","home":"/home/analyst","workdir":"/tmp"}`} {
		logDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(logDir, "passwd"), []byte("worker:x:1000:1000::/home/analyst:/bin/sh\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if identity != "" {
			if err := os.WriteFile(filepath.Join(logDir, "sandbox-identity.json"), []byte(identity), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		raw := loadRawLogs(logDir)
		found := false
		for _, failure := range raw.ObservabilityFailures {
			found = found || failure == "sandbox_identity_missing_or_invalid"
		}
		if !found {
			t.Fatalf("new sandbox with identity %q had no observation failure: %v", identity, raw.ObservabilityFailures)
		}
	}
}

func TestLegacySandboxWithoutIdentityKeepsLegacyLayout(t *testing.T) {
	raw := loadRawLogs(t.TempDir())
	for _, failure := range raw.ObservabilityFailures {
		if failure == "sandbox_identity_missing_or_invalid" {
			t.Fatalf("legacy run flagged as randomized: %v", raw.ObservabilityFailures)
		}
	}
}
