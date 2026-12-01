package main

import (
	"reflect"
	"testing"
)

func TestForkOnlyParentDoesNotHideHarnessInstaller(t *testing.T) {
	a := attributor{
		parent: map[int32]int32{26: 24, 24: 1, 41: 40, 40: 12, 12: 1},
		execed: map[int32]bool{1: true, 12: true, 26: true, 41: true},
	}
	if a.startedByARecordedProcess(26) {
		t.Fatal("fork-only shell below PID 1 is not a package ancestor")
	}
	if !a.startedByARecordedProcess(41) {
		t.Fatal("fork-only shell below a package exec must retain that ancestor")
	}
}

func TestDependencyHooksStayOutOfPackageBehaviorCounts(t *testing.T) {
	raw := rawLogs{PackageSpec: "target@1.0.0", CodeExec: []hookEvent{
		{Type: "function_ctor", CallerFile: "/app/node_modules/dep/index.js", Pid: 7},
		{Type: "function_ctor", CallerFile: "/app/node_modules/target/index.js", Pid: 7},
	}, EnvAccess: []hookEvent{
		{Type: "enumerate", CallerFile: "/app/node_modules/dep/index.js", Pid: 7},
		{Type: "enumerate", CallerFile: "/app/node_modules/target/index.js", Pid: 7},
	}}
	code := buildCodeSignals(raw)
	env := buildEnvSignals(raw, nil)
	if len(code.FunctionCtorCalls) != 1 || code.OtherOwnerEvents[ownerDependency]["function_ctor"] != 1 {
		t.Fatalf("function constructor attribution = %+v", code)
	}
	if len(env.FullEnumerationEvents) != 1 || env.OtherOwnerEvents[ownerDependency]["enumerate"] != 1 {
		t.Fatalf("environment attribution = %+v", env)
	}
}

func TestSamplesAndAgentSettingsHaveDifferentFilesystemBehavior(t *testing.T) {
	raw := rawLogs{FSDiff: []string{"/samples", "/samples/pkg.tgz", "/home/dev/.claude/skills/hook.md", "/tmp/payload.sh"}}
	got := buildFilesystemSignals(raw)
	if len(got.OutsidePackageDir) != 1 || got.OutsidePackageDir[0] != "/tmp/payload.sh" {
		t.Fatalf("outside_package_dir = %v", got.OutsidePackageDir)
	}
	if len(got.AgentConfigWrites) != 1 || got.AgentConfigWrites[0] != "/home/dev/.claude/skills/hook.md" {
		t.Fatalf("agent_config_writes = %v", got.AgentConfigWrites)
	}
}

func TestVerifiedChainDetailKeepsStageAndOwner(t *testing.T) {
	chains := []correlationChain{{Verified: true, Events: []timelineEvent{
		{Kind: "execve", Owner: ownerPackage, Stage: "install"},
		{Kind: "sinkholed_request", Owner: ownerPackage, Stage: "install"},
	}}}
	got := summarizeVerifiedChains(chains)
	if len(got) != 1 || got[0].Count != 1 || got[0].SourceKind != "execve" || got[0].SourceStage != "install" || got[0].NetworkOwner != ownerPackage {
		t.Fatalf("verified chain details = %+v", got)
	}
}

func TestNetworkParentChainReportsMissingLink(t *testing.T) {
	if chain, ok := parentChain(9, map[int32]int32{9: 8, 8: 1}); !ok || len(chain) != 3 {
		t.Fatalf("complete chain = %v, %v", chain, ok)
	}
	if chain, ok := parentChain(9, map[int32]int32{9: 8}); ok || len(chain) != 2 {
		t.Fatalf("partial chain = %v, %v", chain, ok)
	}
}

func TestForkOnlyNetworkLineageCanVerifyPackageChain(t *testing.T) {
	events := []timelineEvent{
		{Time: "2026-10-04T00:00:00Z", Owner: ownerPackage, Source: "process", Kind: "execve", Detail: execCommand{Pid: 40, Pathname: "/bin/sh"}},
		{Time: "2026-10-04T00:00:01Z", Owner: ownerPackage, Source: "network", Kind: "sinkholed_request"},
	}
	network := networkSignals{RawConnectTargets: []rawConnectTarget{{
		Time: "2026-10-04T00:00:01Z", Pid: 41, IP: "203.0.113.4", Port: 443,
		ParentChain: []int32{41, 40, 1}, LineageComplete: true,
	}}}
	got := buildCorrelations(events, network, processSignals{})
	if len(got.Chains) != 1 || !got.Chains[0].Verified {
		t.Fatalf("fork lineage chain = %+v", got.Chains)
	}
}

func TestUnknownNetworkOwnerCannotVerifyChain(t *testing.T) {
	events := []timelineEvent{
		{Time: "2026-10-04T00:00:00Z", Owner: ownerPackage, Source: "env", Kind: "enumerate", Detail: hookEvent{Pid: 40}},
		{Time: "2026-10-04T00:00:01Z", Owner: ownerUnknown, Source: "network", Kind: "sinkholed_request"},
	}
	network := networkSignals{RawConnectTargets: []rawConnectTarget{{Time: "2026-10-04T00:00:01Z", Pid: 40, IP: "203.0.113.4", Port: 443}}}
	got := buildCorrelations(events, network, processSignals{})
	if len(got.Chains) != 1 || got.Chains[0].Verified || got.Chains[0].UnverifiedReason != "non_package_or_unknown_owner" {
		t.Fatalf("unknown network owner chain = %+v", got.Chains)
	}
}

// A package that ships a .claude/.codex/.agents folder gets it unpacked into the installed
// tree. That is the tarball's content, not an agent-config write; the same name written
// into the home directory or the project root still is, even when the tarball carries a
// file of that name too.
func TestShippedAgentFoldersInTheInstalledTreeAreNotAgentConfigWrites(t *testing.T) {
	raw := rawLogs{
		PackageFiles: []string{"package/.claude/agents/review.md", "package/.agents/skills/x.md", "package/index.js"},
		FSDiff: []string{
			"/app/node_modules/pkg/.claude/agents/review.md",
			"/app/node_modules/pkg/.agents/skills/x.md",
			"/app/node_modules/pkg/.codex/not-shipped.toml",
			"/home/dev/.claude/agents/review.md",
			"/app/.claude/settings.json",
		},
	}
	got := buildFilesystemSignals(raw).AgentConfigWrites
	want := []string{
		"/app/node_modules/pkg/.codex/not-shipped.toml",
		"/home/dev/.claude/agents/review.md",
		"/app/.claude/settings.json",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("agent_config_writes = %v, want %v", got, want)
	}
}
