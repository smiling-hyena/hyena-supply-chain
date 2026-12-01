package main

import (
	"reflect"
	"testing"
)

// A scoped package that ships plugin folders under dist/plugins/.agents
// had four agent_config_writes: the harness's own tar extraction (/app/.hyena-local/package/) and
// npm's install directory both hold the folders, and the fs-diff lists the folders themselves,
// which the tarball index (files only) never named. None of it was written by the package.
func TestShippedFoldersInThePackagesOwnTreeAreNotAgentConfigWrites(t *testing.T) {
	raw := rawLogs{
		PackageSpec:  "@scope-a/player@0.9.7",
		PackageFiles: []string{"package/dist/plugins/.agents/plugins/marketplace.json", "package/index.js"},
		FSDiff: []string{
			"/app/.hyena-local/package/dist/plugins/.agents",
			"/app/.hyena-local/package/dist/plugins/.agents/plugins",
			"/app/node_modules/@scope-a/player/dist/plugins/.agents",
			"/app/node_modules/@scope-a/player/dist/plugins/.agents/plugins",
		},
	}
	if got := buildFilesystemSignals(raw).AgentConfigWrites; len(got) != 0 {
		t.Fatalf("agent_config_writes = %v, want none", got)
	}
}

func TestAnAgentFolderTheTarballDoesNotShipStillCountsInTheOwnTree(t *testing.T) {
	raw := rawLogs{
		PackageSpec:  "pkg@1.0.0",
		PackageFiles: []string{"package/index.js"},
		FSDiff: []string{
			"/app/node_modules/pkg/.claude",
			"/app/node_modules/pkg/.claude/settings.json",
			"/app/.hyena-local/package/.agents",
		},
	}
	got := buildFilesystemSignals(raw).AgentConfigWrites
	if len(got) != 3 {
		t.Fatalf("agent_config_writes = %v, want all three (nothing of them was shipped)", got)
	}
}

func TestAnotherPackagesShippedFolderIsNotTheTargetsOwnTree(t *testing.T) {
	raw := rawLogs{
		PackageSpec:  "pkg@1.0.0",
		PackageFiles: []string{"package/.claude/agents/review.md"},
		FSDiff: []string{
			"/app/node_modules/pkg/.claude/agents/review.md",
			"/app/node_modules/other/.claude/agents/review.md",
			"/home/dev/.claude/agents/review.md",
		},
	}
	got := buildFilesystemSignals(raw).AgentConfigWrites
	want := []string{
		"/app/node_modules/other/.claude/agents/review.md",
		"/home/dev/.claude/agents/review.md",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("agent_config_writes = %v, want %v", got, want)
	}
}

func TestAShippedDotfileInTheOwnTreeIsNotASensitiveOrAutostartWrite(t *testing.T) {
	raw := rawLogs{
		PackageSpec:  "pkg@1.0.0",
		PackageFiles: []string{"package/.npmrc", "package/.profile", "package/index.js"},
		FSDiff: []string{
			"/app/node_modules/pkg/.npmrc",
			"/app/node_modules/pkg/.profile",
			"/home/dev/.npmrc",
			"/home/dev/.profile",
		},
	}
	got := buildFilesystemSignals(raw)
	if !reflect.DeepEqual(got.SensitivePathHits, []string{"/home/dev/.npmrc"}) {
		t.Fatalf("sensitive_path_hits = %v", got.SensitivePathHits)
	}
	if !reflect.DeepEqual(got.AutostartWrites, []string{"/home/dev/.profile"}) {
		t.Fatalf("autostart_writes = %v", got.AutostartWrites)
	}
}
