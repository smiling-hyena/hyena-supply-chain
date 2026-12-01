package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// After a fallback the exit code is the offline install's; npm's error block
// above the marker must not decide what kind of failure that was.
func TestInstallFailureAfterFallbackReadsOnlyTheOfflineInstall(t *testing.T) {
	log := "npm error code E403\nnpm error 403 403 Forbidden - GET http://10.86.0.1:8443/left-pad\n" +
		registryFallbackMarker + " (E403); installing the package alone\n" +
		"> fixture@1.0.0 postinstall\nexit 1\n"
	got := classifyInstallFailure(offlineInstallLog(log), "1", "fixture")
	if got == nil || got.Kind == "dependency_unavailable" {
		t.Fatalf("failure = %+v, want the package's own failure", got)
	}
	if got := classifyInstallFailure(offlineInstallLog(log), "0", "fixture"); got != nil {
		t.Fatalf("a successful offline install is not a failure: %+v", got)
	}
	// Without the marker the whole log still counts.
	if got := classifyInstallFailure("npm error code E404\n", "1", "fixture"); got == nil || got.Kind != "dependency_unavailable" {
		t.Fatalf("failure = %+v", got)
	}
}

func TestInstallModeCarriesTheFrontRecord(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("install-mode.json", `{"mode":"registry_fallback","npm_exit_code":"1","npm_error_code":"E403","npm_error_path":""}`)
	write("registry-front.jsonl", strings.Join([]string{
		`{"event": "listening", "listen": "10.86.0.1", "port": 8443}`,
		`{"method": "GET", "path": "/left-pad", "status": 200, "bytes": 900}`,
		`{"method": "GET", "path": "/left-pad/-/left-pad-1.3.0.tgz", "status": 200, "bytes": 2000}`,
		`{"method": "GET", "path": "/evil", "status": 403, "bytes": 40, "reason": "package not in this analysis's allowlist"}`,
		`{"method": "POST", "path": "/-/npm/v1/security/audits", "status": 405, "bytes": 0, "refused_by": "front"}`,
		`not json`,
	}, "\n"))
	mode := loadInstallMode(dir)
	if mode == nil || mode.Mode != "registry_fallback" || mode.NpmErrorCode != "E403" {
		t.Fatalf("mode = %+v", mode)
	}
	front := mode.RegistryFront
	if front == nil || front.Requests != 4 || front.Served != 2 || front.Refused != 2 {
		t.Fatalf("front = %+v", front)
	}
	if front.RefusedRequests[0].Path != "/evil" || !strings.Contains(front.RefusedRequests[0].Reason, "allowlist") {
		t.Fatalf("refused = %+v", front.RefusedRequests)
	}
	if loadInstallMode(t.TempDir()) != nil {
		t.Fatal("a run without install-mode.json has no install mode")
	}
}

// The registry install's tee is the harness; npm is the installer, and a
// dependency's script is the dependency's.
func TestRegistryInstallAttribution(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", "sandbox", "entrypoint.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for command := range entrypointCommands {
		if strings.HasPrefix(command, "tee ") && !strings.Contains(string(body), "| "+command) {
			t.Errorf("entrypoint.sh no longer runs: %s", command)
		}
	}
	if !strings.Contains(string(body), registryFallbackMarker) {
		t.Error("entrypoint.sh no longer prints the fallback marker")
	}
	if !isEntrypointCommand(execCommand{Pid: 9, Ppid: 1, Argv: []string{"tee", "/tmp/.dast-npm-install.log"}}) {
		t.Error("tee is not recognised as the entrypoint's")
	}
	if isEntrypointCommand(execCommand{Pid: 9, Ppid: 1, Argv: []string{"tee", "/tmp/elsewhere"}}) {
		t.Error("any tee is recognised as the entrypoint's")
	}
}
