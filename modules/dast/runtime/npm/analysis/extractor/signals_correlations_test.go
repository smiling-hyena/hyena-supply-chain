package main

import "testing"

func TestTimeNearPairsWithinWindowOnly(t *testing.T) {
	events := []timelineEvent{
		{Time: "2026-08-25T09:00:00Z", Owner: ownerPackage, Source: "env", Kind: "enumerate"},
		{Time: "2026-08-25T09:00:03Z", Owner: ownerPackage, Source: "network", Kind: "sinkholed_request"}, // 3s later -- within window
		{Time: "2026-08-25T09:01:00Z", Owner: ownerPackage, Source: "network", Kind: "sinkholed_request"}, // 60s later -- outside window
	}
	pairs := timeNear(events, "env", "enumerate", "network", "sinkholed_request", 5.0)
	if len(pairs) != 1 {
		t.Fatalf("timeNear = %d pairs, want 1", len(pairs))
	}
	if pairs[0].GapSeconds != 3 {
		t.Errorf("GapSeconds = %v, want 3", pairs[0].GapSeconds)
	}
}

func TestTimeNearIgnoresEarlierBEvents(t *testing.T) {
	// A network event *before* the env access shouldn't count as a consequence of it.
	events := []timelineEvent{
		{Time: "2026-08-25T09:00:00Z", Owner: ownerPackage, Source: "network", Kind: "sinkholed_request"},
		{Time: "2026-08-25T09:00:05Z", Owner: ownerPackage, Source: "env", Kind: "enumerate"},
	}
	pairs := timeNear(events, "env", "enumerate", "network", "sinkholed_request", 5.0)
	if len(pairs) != 0 {
		t.Errorf("timeNear = %d pairs, want 0 (the only network event happened before the env access)", len(pairs))
	}
}

func TestBuildCorrelationsChainsEnvBulkAccessToNetwork(t *testing.T) {
	events := []timelineEvent{
		{Time: "2026-08-25T09:00:00Z", Owner: ownerPackage, Source: "env", Kind: "enumerate"},
		{Time: "2026-08-25T09:00:02Z", Owner: ownerPackage, Source: "network", Kind: "sinkholed_request"},
	}
	got := buildCorrelations(events, networkSignals{}, processSignals{})
	if len(got.Chains) != 1 {
		t.Fatalf("Chains = %d, want 1", len(got.Chains))
	}
	if got.Chains[0].GapSeconds != 2 {
		t.Errorf("GapSeconds = %v, want 2", got.Chains[0].GapSeconds)
	}
}

func TestBuildCorrelationsVerifiesChainByActorLineage(t *testing.T) {
	// The env access came from pid 40; the request was made by pid 41, which
	// pid 40 spawned. Same actor, right order -- this chain is verified and may
	// promote a rollup severity.
	events := []timelineEvent{
		{Time: "2026-08-25T09:00:00Z", Owner: ownerPackage, Source: "env", Kind: "enumerate", Detail: hookEvent{Pid: 40}},
		{Time: "2026-08-25T09:00:02Z", Owner: ownerPackage, Source: "network", Kind: "sinkholed_request"},
	}
	network := networkSignals{RawConnectTargets: []rawConnectTarget{
		{Time: "2026-08-25T09:00:01Z", Pid: 41, IP: "203.0.113.7", Port: 443},
	}}
	process := processSignals{Commands: []execCommand{{Pid: 41, Ppid: 40}}}

	got := buildCorrelations(events, network, process)
	if len(got.Chains) != 1 {
		t.Fatalf("Chains = %d, want 1", len(got.Chains))
	}
	chain := got.Chains[0]
	if !chain.Verified {
		t.Fatalf("Verified = false (reason %q), want true", chain.UnverifiedReason)
	}
	if chain.ActorPid != 40 || chain.NetworkActorPid != 41 {
		t.Errorf("actor pids = %d -> %d, want 40 -> 41", chain.ActorPid, chain.NetworkActorPid)
	}
	if verifiedChainCount(got.Chains) != 1 {
		t.Errorf("verifiedChainCount = %d, want 1", verifiedChainCount(got.Chains))
	}
}

func TestBehaviorFlowKeepsObservedStepsAndVerification(t *testing.T) {
	correlations := correlationsResult{Chains: []correlationChain{{
		Title: "Network activity after environment access", Confidence: 0.8, GapSeconds: 1,
		Verified: true, VerifiedBy: []string{"time_order", "actor_lineage"},
		Events: []timelineEvent{
			{Time: "2026-08-25T09:00:00Z", Stage: "install", Owner: ownerPackage, Source: "env", Kind: "enumerate", Detail: hookEvent{Pid: 40}},
			{Time: "2026-08-25T09:00:01Z", Stage: "install", Owner: ownerPackage, Source: "network", Kind: "sinkholed_request", Detail: sinkholedRequestEvent{netsimEvent: netsimEvent{SNI: "example.invalid", networkActor: networkActor{Pid: 41}}}},
		},
	}}}

	flow := buildBehaviorFlow(correlations)
	if flow.Source != "correlations" || len(flow.Chains) != 1 {
		t.Fatalf("flow = %+v", flow)
	}
	chain := flow.Chains[0]
	if !chain.Verified || len(chain.Steps) != 2 {
		t.Fatalf("chain = %+v", chain)
	}
	if chain.Steps[0].Pid != 40 || chain.Steps[0].Target.Value != "environment" {
		t.Errorf("source step = %+v", chain.Steps[0])
	}
	if chain.Steps[1].Pid != 41 || chain.Steps[1].Target.Value != "example.invalid" {
		t.Errorf("network step = %+v", chain.Steps[1])
	}
}

func TestBuildCorrelationsLeavesUnrelatedActorChainUnverified(t *testing.T) {
	// Two unrelated processes that happened to act within five seconds of each
	// other. The chain stays evidence, not a promotion.
	events := []timelineEvent{
		{Time: "2026-08-25T09:00:00Z", Owner: ownerPackage, Source: "env", Kind: "enumerate", Detail: hookEvent{Pid: 40}},
		{Time: "2026-08-25T09:00:02Z", Owner: ownerPackage, Source: "network", Kind: "sinkholed_request"},
	}
	network := networkSignals{RawConnectTargets: []rawConnectTarget{
		{Time: "2026-08-25T09:00:01Z", Pid: 99, IP: "203.0.113.7", Port: 443},
	}}
	process := processSignals{Commands: []execCommand{{Pid: 99, Ppid: 1}}}

	got := buildCorrelations(events, network, process)
	if len(got.Chains) != 1 {
		t.Fatalf("Chains = %d, want 1", len(got.Chains))
	}
	if got.Chains[0].Verified {
		t.Error("Verified = true, want false (pid 99 is not pid 40 or its descendant)")
	}
	if got.Chains[0].UnverifiedReason != "actor_unrelated" {
		t.Errorf("UnverifiedReason = %q, want actor_unrelated", got.Chains[0].UnverifiedReason)
	}
}

func TestBuildCorrelationsLeavesChainUnverifiedWithoutConnectEvidence(t *testing.T) {
	// A run whose trace lost its connect events can't attribute the request.
	// Missing observation must read as unverified, never as benign.
	events := []timelineEvent{
		{Time: "2026-08-25T09:00:00Z", Owner: ownerPackage, Source: "code", Kind: "base64_decode", Detail: hookEvent{Pid: 40}},
		{Time: "2026-08-25T09:00:01Z", Owner: ownerPackage, Source: "network", Kind: "sinkholed_request"},
	}
	got := buildCorrelations(events, networkSignals{}, processSignals{})
	if len(got.Chains) != 1 {
		t.Fatalf("Chains = %d, want 1", len(got.Chains))
	}
	if got.Chains[0].UnverifiedReason != "network_actor_unattributed" {
		t.Errorf("UnverifiedReason = %q, want network_actor_unattributed", got.Chains[0].UnverifiedReason)
	}
}

func TestBuildCorrelationsOnlyChainsShellExecToNetworkNotOtherCommands(t *testing.T) {
	events := []timelineEvent{
		{Time: "2026-08-25T09:00:00Z", Owner: ownerPackage, Source: "process", Kind: "execve", Detail: execCommand{Pathname: "/usr/bin/node"}},
		{Time: "2026-08-25T09:00:01Z", Owner: ownerPackage, Source: "network", Kind: "sinkholed_request"},
		{Time: "2026-08-25T09:00:02Z", Owner: ownerPackage, Source: "process", Kind: "execve", Detail: execCommand{Pathname: "/bin/bash"}},
		{Time: "2026-08-25T09:00:03Z", Owner: ownerPackage, Source: "network", Kind: "sinkholed_request"},
	}
	got := buildCorrelations(events, networkSignals{}, processSignals{})
	if len(got.Chains) != 1 {
		t.Fatalf("Chains = %d, want 1 (only the bash exec, not the node exec)", len(got.Chains))
	}
}

func TestRequestActorToleratesWholeSecondNetsimStamps(t *testing.T) {
	// netsim.json records whole seconds, so a request can look like it happened
	// a fraction of a second before the connect() that caused it.
	events := []timelineEvent{
		{Time: "2026-08-25T09:00:00.100Z", Owner: ownerPackage, Source: "env", Kind: "enumerate", Detail: hookEvent{Pid: 40}},
		{Time: "2026-08-25T09:00:01Z", Owner: ownerPackage, Source: "network", Kind: "sinkholed_request"},
	}
	network := networkSignals{RawConnectTargets: []rawConnectTarget{
		{Time: "2026-08-25T09:00:01.700Z", Pid: 40, IP: "203.0.113.7", Port: 443},
	}}
	got := buildCorrelations(events, network, processSignals{Commands: []execCommand{{Pid: 40, Ppid: 1}}})
	if len(got.Chains) != 1 {
		t.Fatalf("Chains = %d, want 1", len(got.Chains))
	}
	if !got.Chains[0].Verified {
		t.Errorf("Verified = false (reason %q), want true", got.Chains[0].UnverifiedReason)
	}
}

func TestBuildCorrelationsPairsOnlyLaterNearbyEvents(t *testing.T) {
	events := []timelineEvent{
		{Time: "2026-08-27T00:00:00Z", Owner: ownerPackage, Source: "env", Kind: "enumerate"},
		{Time: "2026-08-27T00:00:03Z", Owner: ownerPackage, Source: "network", Kind: "sinkholed_request"},
		{Time: "2026-08-27T00:00:10Z", Owner: ownerPackage, Source: "network", Kind: "sinkholed_request"},
	}

	result := buildCorrelations(events, networkSignals{}, processSignals{})
	if len(result.Chains) != 1 {
		t.Fatalf("expected one nearby chain, got %#v", result.Chains)
	}
	if result.Chains[0].GapSeconds != 3 {
		t.Fatalf("expected three-second gap, got %v", result.Chains[0].GapSeconds)
	}
}

func TestBuildCorrelationsDoesNotPairEventsWithoutAPackageOwner(t *testing.T) {
	// Only events owned by the package start or end a chain. An
	// event with an empty or unknown owner (no process could be tied to it) no longer
	// pairs, so a harness or unattributed event cannot manufacture a chain.
	for _, owner := range []string{"", ownerUnknown, ownerDependency, ownerHarness, ownerInstaller, ownerRuntime} {
		events := []timelineEvent{
			{Time: "2026-08-27T00:00:00Z", Owner: owner, Source: "env", Kind: "enumerate"},
			{Time: "2026-08-27T00:00:03Z", Owner: ownerPackage, Source: "network", Kind: "sinkholed_request"},
		}
		if got := buildCorrelations(events, networkSignals{}, processSignals{}); len(got.Chains) != 0 {
			t.Errorf("owner %q source paired into a chain: %#v", owner, got.Chains)
		}
	}
}

func TestBuildInfraIPsUsesRunSpecificAddresses(t *testing.T) {
	addresses := buildInfraIPs(networkInfo{
		GatewayIP: "172.31.0.1", ContainerIP: "172.31.0.3", NetsimIP: "172.31.0.4",
	})
	if !addresses["172.31.0.1"] || !addresses["172.31.0.3"] || !addresses["172.31.0.4"] {
		t.Fatalf("run-specific control-plane addresses must be excluded: %#v", addresses)
	}
	if addresses["172.30.0.1"] {
		t.Fatalf("a dynamic network must not inherit the old fixed gateway")
	}
}
