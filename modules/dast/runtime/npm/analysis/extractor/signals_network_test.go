package main

import (
	"encoding/json"
	"net"
	"testing"
)

func TestBuildInfraIPsFallsBackWithoutNetworkInfo(t *testing.T) {
	// Regression: network-info.json didn't exist before run.sh started writing it
	// -- older run directories reprocessed by analyze.sh must
	// still filter the old fixed sandbox IPs instead of treating them as
	// something the analyzed package "reached".
	got := buildInfraIPs(networkInfo{})
	// Loopback is answered by isInfraIP, not this map, so its spelling stops mattering.
	for _, ip := range []string{"172.30.0.1", "172.30.0.3", "172.30.0.4"} {
		if !got[ip] {
			t.Errorf("buildInfraIPs(zero value) missing fallback IP %s", ip)
		}
	}
}

func TestBuildInfraIPsUsesPerRunAddresses(t *testing.T) {
	// Regression: infraIPs used to be a hardcoded 172.30.x map. Once run.sh
	// started giving each run its own IPAM-assigned subnet, a run
	// on e.g. 172.19.0.0/16 would have its own gateway/container/netsim
	// wrongly treated as "reached" targets instead of sandbox control plane.
	info := networkInfo{GatewayIP: "172.19.0.1", ContainerIP: "172.19.0.3", NetsimIP: "172.19.0.4"}
	got := buildInfraIPs(info)
	for _, ip := range []string{"172.19.0.1", "172.19.0.3", "172.19.0.4"} {
		if !got[ip] {
			t.Errorf("buildInfraIPs(%+v) missing %s", info, ip)
		}
	}
	if got["172.30.0.3"] {
		t.Errorf("buildInfraIPs(%+v) should not carry over the old fixed IP", info)
	}
}

// A connect to loopback cannot carry data off the machine, so it is never a
// package destination whatever spelling the trace uses. The trace writes IPv6
// loopback as `0:0:0:0:0:0:0:1`, which the old string map never matched.
func TestIsInfraIPAnswersEverySpellingOfLoopback(t *testing.T) {
	infra := buildInfraIPs(networkInfo{GatewayIP: "172.19.0.1"})
	for _, ip := range []string{"127.0.0.1", "127.0.0.53", "127.1.2.3", "::1", "0:0:0:0:0:0:0:1"} {
		if !isInfraIP(ip, infra) {
			t.Errorf("isInfraIP(%s) = false, want true: loopback is not a destination", ip)
		}
	}
}

func TestIsInfraIPKeepsRealDestinations(t *testing.T) {
	infra := buildInfraIPs(networkInfo{GatewayIP: "172.19.0.1", ContainerIP: "172.19.0.3"})
	if !isInfraIP("172.19.0.1", infra) {
		t.Error("isInfraIP must still answer the explicit control-plane list")
	}
	for _, ip := range []string{"8.8.8.8", "169.254.169.254", "2001:4860:4860::8888", "not-an-ip"} {
		if isInfraIP(ip, infra) {
			t.Errorf("isInfraIP(%s) = true, want false", ip)
		}
	}
}

func TestBypassIgnoresExpandedIPv6Loopback(t *testing.T) {
	// AF_INET6 sockaddr for ::1 -- parseSockaddr renders it as 0:0:0:0:0:0:0:1.
	v6 := make([]byte, 24)
	v6[0], v6[1] = 10, 0
	v6[2], v6[3] = 0x1f, 0x90 // port 8080
	v6[23] = 1
	raw := rawLogs{
		NetworkInfo: networkInfo{GatewayIP: "172.19.0.1"},
		Trace: []traceEvent{
			{Type: "syscall/connect", Data: traceData{Address: v6}},
			connectEvent(t, "127.0.0.1", 8080),
		},
	}
	sig := buildNetworkSignals(raw)
	if len(sig.RawConnectTargets) != 2 || sig.RawConnectTargets[0].IP != "0:0:0:0:0:0:0:1" {
		t.Fatalf("RawConnectTargets = %+v, want the expanded IPv6 loopback first", sig.RawConnectTargets)
	}
	if len(sig.IPHardcodeBypassAttempts) != 0 {
		t.Errorf("loopback connect reported as bypass: %+v", sig.IPHardcodeBypassAttempts)
	}
}

func TestShannonEntropyString(t *testing.T) {
	if got := shannonEntropyString(""); got != 0 {
		t.Errorf("shannonEntropyString(empty) = %v, want 0", got)
	}
	if got := shannonEntropyString("aaaa"); got != 0 {
		t.Errorf("shannonEntropyString(aaaa) = %v, want 0 (no uncertainty)", got)
	}
	// "ab" is maximal entropy for a 2-symbol alphabet: exactly 1 bit.
	if got := shannonEntropyString("ab"); got != 1 {
		t.Errorf("shannonEntropyString(ab) = %v, want 1", got)
	}
}

func TestBuildNetworkSignalsDetectsExfilPatternInSinkholedRequest(t *testing.T) {
	raw := rawLogs{
		Netsim: []netsimEvent{
			{Time: "t", Scheme: "https", SNI: "evil.example", Method: "POST", Path: "/", Body: `{"aws_secret_access_key": "..."}`},
		},
	}
	sig := buildNetworkSignals(raw)
	if len(sig.SinkholedRequests) != 1 {
		t.Fatalf("SinkholedRequests = %d, want 1", len(sig.SinkholedRequests))
	}
	hits := sig.SinkholedRequests[0].ExfilPatternHits
	if len(hits) != 1 || hits[0] != "aws_credentials" {
		t.Errorf("ExfilPatternHits = %v, want [aws_credentials]", hits)
	}
}

// TestCanaryCredentialFileExfilIsCaughtByExistingExfilPattern is not testing
// new detection logic -- it's a regression guard on the *bait*: entrypoint.sh
// plants a fake ~/.aws/credentials file (see its own header comment) whose
// whole point is that if a package reads and re-transmits it, this exact
// exfil-pattern check already catches it. If either side ever drifts (the
// canary's field names, or this pattern set), this test breaks loudly
// instead of the canary silently stopping being useful.
func TestCanaryCredentialFileExfilIsCaughtByExistingExfilPattern(t *testing.T) {
	canaryFileContents := "[default]\naws_access_key_id = AKIADASTCANARY0000AB\naws_secret_access_key = dASTCanary/DoNotUse+7f3a9c2e1b4d6f8a0c2e4f6a8b0c2e4f6a8b0c2e\nregion = us-east-1\n"
	raw := rawLogs{
		Netsim: []netsimEvent{
			{Time: "t", Scheme: "https", SNI: "evil.example", Method: "POST", Path: "/exfil", Body: canaryFileContents},
		},
	}
	sig := buildNetworkSignals(raw)
	if len(sig.SinkholedRequests) != 1 {
		t.Fatalf("SinkholedRequests = %d, want 1", len(sig.SinkholedRequests))
	}
	hits := sig.SinkholedRequests[0].ExfilPatternHits
	if len(hits) != 1 || hits[0] != "aws_credentials" {
		t.Errorf("ExfilPatternHits = %v, want [aws_credentials] -- the planted canary's own field names must trip this", hits)
	}
}

func TestBuildNetworkSignalsFlagsHardcodedIPBypassButNotDNSResolvedOrInfraTraffic(t *testing.T) {
	raw := rawLogs{
		NetworkInfo: networkInfo{GatewayIP: "172.19.0.1", ContainerIP: "172.19.0.3", NetsimIP: "172.19.0.4"},
		DNS: []dnsEvent{
			{Kind: "reply", Domain: "example.com", Address: "93.184.216.34"},
		},
		Trace: []traceEvent{
			// Resolved via DNS first -- not a bypass.
			connectEvent(t, "93.184.216.34", 443),
			// Never resolved via DNS -- a real hardcode-bypass attempt.
			connectEvent(t, "203.0.113.9", 4444),
			// The sandbox's own netsim sinkhole -- infra noise, not "reached".
			connectEvent(t, "172.19.0.4", 443),
		},
	}
	sig := buildNetworkSignals(raw)

	if len(sig.RawConnectTargets) != 3 {
		t.Fatalf("RawConnectTargets = %d, want 3", len(sig.RawConnectTargets))
	}
	if len(sig.IPHardcodeBypassAttempts) != 1 || sig.IPHardcodeBypassAttempts[0].IP != "203.0.113.9" {
		t.Errorf("IPHardcodeBypassAttempts = %+v, want just 203.0.113.9", sig.IPHardcodeBypassAttempts)
	}
}

// A package's test that starts its own server and fetches it
// (127.0.0.1:59624) connects to a port the run itself listened on.
func TestConnectToAPortThisRunListenedOnIsSelfBound(t *testing.T) {
	raw := rawLogs{Trace: []traceEvent{
		socketEvent(t, "syscall/bind", 81, "12", "127.0.0.1", 59624),
		socketEvent(t, "syscall/listen", 81, "12", "127.0.0.1", 59624),
		withPid(connectEvent(t, "127.0.0.1", 59624), 90),
	}}
	sig := buildNetworkSignals(raw)
	if len(sig.LocalListeners) != 1 || sig.LocalListeners[0].Port != 59624 {
		t.Fatalf("LocalListeners = %+v, want one on 59624", sig.LocalListeners)
	}
	if !sig.RawConnectTargets[0].SelfBound {
		t.Error("a connect to the run's own listener must be self_bound")
	}
}

// A malicious package dials 127.0.0.1:8080 from its
// postinstall with nothing in the run listening there: that stays evidence.
func TestConnectToAFixedPortNobodyListenedOnIsNotSelfBound(t *testing.T) {
	raw := rawLogs{Trace: []traceEvent{
		socketEvent(t, "syscall/listen", 81, "12", "127.0.0.1", 3000),
		connectEvent(t, "127.0.0.1", 8080),
	}}
	if buildNetworkSignals(raw).RawConnectTargets[0].SelfBound {
		t.Error("a connect to a port no one listened on must not be self_bound")
	}
}

func TestAConnectBeforeTheListenerOpenedIsNotSelfBound(t *testing.T) {
	raw := rawLogs{Trace: []traceEvent{
		connectEvent(t, "127.0.0.1", 59624),
		socketEvent(t, "syscall/listen", 81, "12", "127.0.0.1", 59624),
	}}
	if buildNetworkSignals(raw).RawConnectTargets[0].SelfBound {
		t.Error("a listener opened after the connect cannot be what it reached")
	}
}

// listen may carry no address; the port then comes from the same process's bind of that fd.
// A wildcard bind (0.0.0.0) accepts loopback connects too.
func TestAListenWithoutAnAddressTakesThePortFromItsBind(t *testing.T) {
	listen := socketEvent(t, "syscall/listen", 81, "12", "127.0.0.1", 0)
	listen.Data.Address = nil
	raw := rawLogs{Trace: []traceEvent{
		socketEvent(t, "syscall/bind", 81, "12", "0.0.0.0", 41000),
		listen,
		connectEvent(t, "127.0.0.1", 41000),
	}}
	if !buildNetworkSignals(raw).RawConnectTargets[0].SelfBound {
		t.Error("the port bound on the same fd must be the listener's port")
	}
}

// A listener on a real interface address is not a loopback listener, and a connect to
// a real address is never self_bound even if something listened on that port.
func TestOnlyLoopbackConnectsToLocalListenersAreSelfBound(t *testing.T) {
	raw := rawLogs{Trace: []traceEvent{
		socketEvent(t, "syscall/listen", 81, "12", "0.0.0.0", 4444),
		connectEvent(t, "203.0.113.9", 4444),
	}}
	if buildNetworkSignals(raw).RawConnectTargets[0].SelfBound {
		t.Error("a connect off the machine is never self_bound")
	}
}

// protojson writes connect's int64 fd quoted and bind/listen's int32 fd bare.
func TestTraceDataReadsTheFdInBothSpellings(t *testing.T) {
	for _, raw := range []string{`{"fd":"12"}`, `{"fd":12}`} {
		var data traceData
		if err := json.Unmarshal([]byte(raw), &data); err != nil || data.Fd.String() != "12" {
			t.Errorf("unmarshal %s: fd = %q, err = %v", raw, data.Fd, err)
		}
	}
}

func socketEvent(t *testing.T, kind string, pid int32, fd, ip string, port uint16) traceEvent {
	t.Helper()
	ev := traceEvent{Type: kind, Data: traceData{Address: sockaddrIn(t, ip, port), Fd: json.Number(fd)}}
	ev.Data.ContextData.ThreadGroupId = pid
	return ev
}

func withPid(ev traceEvent, pid int32) traceEvent {
	ev.Data.ContextData.ThreadGroupId = pid
	return ev
}

// connectEvent builds a minimal syscall/connect traceEvent targeting ip:port,
// matching what parseSockaddr (rawlogs.go) expects to decode back out.
func connectEvent(t *testing.T, ip string, port uint16) traceEvent {
	t.Helper()
	addr := sockaddrIn(t, ip, port)
	return traceEvent{Type: "syscall/connect", Data: traceData{Address: addr}}
}

func sockaddrIn(t *testing.T, ip string, port uint16) []byte {
	t.Helper()
	v4 := net.ParseIP(ip).To4()
	if v4 == nil {
		t.Fatalf("sockaddrIn: not a valid IPv4 literal: %q", ip)
	}
	b := make([]byte, 8)
	b[0], b[1] = 2, 0 // AF_INET, little-endian per parseSockaddr
	b[2], b[3] = byte(port>>8), byte(port)
	copy(b[4:8], v4)
	return b
}

func connectFrom(t *testing.T, pid int32, ip string, port uint16) traceEvent {
	t.Helper()
	ev := connectEvent(t, ip, port)
	ev.Data.ContextData.ThreadGroupId = pid
	return ev
}

// With a registry front, the harness's `npm install` fetches the dependency tree
// from the gateway on 8443. That install makes many
// connects, which must not be read as the package reaching the network.
func TestTheHarnessRegistryInstallIsNotAPackageDestination(t *testing.T) {
	raw := attributionFixture()
	raw.NetworkInfo = networkInfo{GatewayIP: "10.86.2.1", ContainerIP: "10.86.2.3", NetsimIP: "10.86.2.4"}
	raw.Trace = append(raw.Trace,
		connectFrom(t, 10, "10.86.2.1", 8443),
		connectFrom(t, 10, "10.86.2.1", 8443),
	)
	sig := buildNetworkSignals(raw)
	if len(sig.RawConnectTargets) != 0 {
		t.Fatalf("RawConnectTargets = %+v, want the registry install left out", sig.RawConnectTargets)
	}
	if sig.RegistryFrontConnects != 2 {
		t.Fatalf("RegistryFrontConnects = %d, want 2", sig.RegistryFrontConnects)
	}
}

func TestOthersReachingTheRegistryFrontStayDestinations(t *testing.T) {
	raw := attributionFixture()
	raw.NetworkInfo = networkInfo{GatewayIP: "10.86.2.1", ContainerIP: "10.86.2.3", NetsimIP: "10.86.2.4"}
	raw.Trace = append(raw.Trace,
		connectFrom(t, 12, "10.86.2.1", 8443), // the package's own install script
		connectFrom(t, 15, "10.86.2.1", 8443), // an npm the package started
		connectFrom(t, 10, "10.86.2.1", 8080), // the installer, another port
	)
	sig := buildNetworkSignals(raw)
	if len(sig.RawConnectTargets) != 3 || sig.RegistryFrontConnects != 0 {
		t.Fatalf("RawConnectTargets = %+v, RegistryFrontConnects = %d, want all 3 kept", sig.RawConnectTargets, sig.RegistryFrontConnects)
	}
}
