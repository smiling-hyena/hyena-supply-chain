package main

import "testing"

// A postinstall shell ran at
// 19:28:49.299 and netsim stamped its request 19:28:49Z (truncated). The chain
// has to form regardless of where the second boundary falls.
func TestChainSurvivesNetsimSecondTruncation(t *testing.T) {
	events := []timelineEvent{
		{Time: "2026-09-26T19:28:49Z", Owner: ownerPackage, Source: "network", Kind: "sinkholed_request"},
		{Time: "2026-09-26T19:28:49.299697998Z", Source: "process", Kind: "execve", Owner: ownerDependency,
			Detail: execCommand{Pid: 20, Pathname: "/bin/sh", Argv: []string{"sh", "-c", "node index.js"}}},
	}
	if pairs := timeNear(events, "process", "execve", "network", "sinkholed_request", defaultCorrelationWindowS); len(pairs) != 0 {
		t.Fatalf("dependency source formed %d package chains", len(pairs))
	}
}

// npm's registry connects and DNS lookups are never what a sinkholed request
// went out on; the nearest one must not be picked as its actor.
func TestRequestActorSkipsNpmOwnConnects(t *testing.T) {
	n := networkSignals{
		RawConnectTargets: []rawConnectTarget{
			{Time: "2026-09-26T19:28:49.300Z", Pid: 21, IP: "172.30.0.4", Port: 443},
			{Time: "2026-09-26T19:28:49.900Z", Pid: 5, IP: "104.16.3.34", Port: 443},
			{Time: "2026-09-26T19:28:49.950Z", Pid: 5, IP: "10.86.0.1", Port: 53},
		},
		NetworkIOCs: []networkIOC{{Type: "ip", Value: "104.16.3.34", Classification: "registry"}},
	}
	v := newChainVerifier(n, processSignals{}, defaultCorrelationWindowS)
	pid, ok := v.requestActor("2026-09-26T19:28:50Z")
	if !ok || pid != 21 {
		t.Fatalf("actor = %d %v, want 21", pid, ok)
	}
}

// Local samples are installed from /samples/<file>.tgz; the spec names no
// package, and the snapshot may lack /app/package.json.
func TestTargetNameFromRequireProbe(t *testing.T) {
	raw := rawLogs{PackageSpec: "/samples/x.tgz", RequireProbe: requireProbeResult{Probed: []requireProbeEntry{{Name: "ctf-demo-pkg"}}}}
	if got := targetPackageName(raw); got != "ctf-demo-pkg" {
		t.Fatalf("target = %q", got)
	}
	a := newAttributor(raw, nil)
	if got := a.ownerFromFile("/app/node_modules/ctf-demo-pkg/index.js"); got != ownerPackage {
		t.Fatalf("owner = %q", got)
	}
}

// scanner-demo walked 10.86.0.2-20 on ports 22/445/80 without a single lookup. A
// LAN sweep is a finding; only link-local and metadata addresses, which have
// no name to resolve, are left out.
func TestPrivateSweepStaysABypass(t *testing.T) {
	for ip, want := range map[string]bool{"10.86.0.7": true, "169.254.10.1": false, "169.254.169.254": false, "8.8.8.8": true} {
		scope := addressScope(ip)
		got := scope != scopeLinkLocal && scope != scopeMetadata
		if got != want {
			t.Errorf("%s counts as bypass = %v, want %v", ip, got, want)
		}
	}
}
