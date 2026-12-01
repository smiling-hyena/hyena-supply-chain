package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// The network as one run laid it out: the container, the resolver
// on the gateway, and netsim answering every name.
var actorNet = networkInfo{GatewayIP: "10.86.0.1", ContainerIP: "10.86.0.3", NetsimIP: "10.86.0.4"}

var actorT0 = time.Date(2026, 10, 3, 8, 16, 31, 300_000_000, time.UTC)

func at(offset time.Duration) string { return actorT0.Add(offset).Format(time.RFC3339Nano) }

// timedPCAP writes packets with their capture time, which the TLS/DNS fixtures
// in pcap_tls_test.go leave at zero.
type timedPCAP struct{ buf bytes.Buffer }

func newTimedPCAP() *timedPCAP {
	w := &timedPCAP{}
	for _, v := range []any{uint32(0xA1B2C3D4), uint16(2), uint16(4), uint32(0), uint32(0), uint32(65535), uint32(1)} {
		binary.Write(&w.buf, binary.LittleEndian, v) //nolint:errcheck
	}
	return w
}

func (w *timedPCAP) add(when time.Duration, frame []byte) {
	ts := actorT0.Add(when)
	for _, v := range []any{uint32(ts.Unix()), uint32(ts.Nanosecond() / 1000), uint32(len(frame)), uint32(len(frame))} {
		binary.Write(&w.buf, binary.LittleEndian, v) //nolint:errcheck
	}
	w.buf.Write(frame)
}

func (w *timedPCAP) syn(when time.Duration, srcPort, dstPort uint16) {
	seg := tcpSegment(srcPort, dstPort, nil)
	seg[13] = 0x02
	w.add(when, ethIPv4Frame(6, [4]byte{10, 86, 0, 3}, [4]byte{10, 86, 0, 4}, seg))
}

func (w *timedPCAP) query(when time.Duration, srcPort uint16) {
	w.add(when, ethIPv4Frame(17, [4]byte{10, 86, 0, 3}, [4]byte{10, 86, 0, 1}, udpSegment(srcPort, 53, []byte{0, 1})))
}

func (w *timedPCAP) writeTo(t *testing.T, dir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "network.pcap"), w.buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func cloneTrace(parent, child int32, when time.Duration) traceEvent {
	return traceEvent{Time: at(when), Type: "sentry/clone", Data: traceData{
		ContextData:          traceContextData{ThreadGroupId: parent, ProcessName: "bash", Cwd: "/app/node_modules/@scope/pkg"},
		CreatedThreadGroupId: child,
	}}
}

func connectAt(t *testing.T, pid int32, ip string, port uint16, when time.Duration) traceEvent {
	t.Helper()
	ev := connectFrom(t, pid, ip, port)
	ev.Time = at(when)
	return ev
}

func TestTheDNSLogKeepsTheClientPortDnsmasqExtraWrites(t *testing.T) {
	dir := t.TempDir()
	log := "2026-10-03T08:16:31.301645076Z Oct  3 08:16:31 dnsmasq[1]: 1 10.86.0.3/36626 query[A] fork-only.lineage.test from 10.86.0.3\n" +
		"2026-10-03T08:16:31.301670636Z Oct  3 08:16:31 dnsmasq[1]: 1 10.86.0.3/36626 config fork-only.lineage.test is 10.86.0.4\n" +
		// The format before --log-queries=extra: no port, and still a query.
		"2026-10-02T15:00:00.000000000Z Oct  2 15:00:00 dnsmasq[1]: query[A] old.example from 10.86.0.3\n"
	if err := os.WriteFile(filepath.Join(dir, "dns.log"), []byte(log), 0o644); err != nil {
		t.Fatal(err)
	}
	got := loadDNSLog(dir)
	if len(got) != 2 {
		t.Fatalf("parsed %d events, want 2 queries: %+v", len(got), got)
	}
	if got[0].Domain != "fork-only.lineage.test" || got[0].ClientPort != 36626 || got[0].From != "10.86.0.3" {
		t.Errorf("extra-format query = %+v", got[0])
	}
	if got[1].Domain != "old.example" || got[1].ClientPort != 0 {
		t.Errorf("old-format query = %+v", got[1])
	}
}

func TestPCAPPacketsCarryTheirTimeAndTCPFlags(t *testing.T) {
	dir := t.TempDir()
	w := newTimedPCAP()
	w.syn(2*time.Millisecond, 28049, 80)
	w.query(time.Millisecond, 36626)
	w.writeTo(t, dir)
	got := loadPCAPPackets(filepath.Join(dir, "network.pcap"))
	if len(got) != 2 {
		t.Fatalf("got %d packets, want 2", len(got))
	}
	syn := got[0]
	if syn.UDP || !syn.SYN || syn.ACK || syn.SrcPort != 28049 || syn.DstIP != "10.86.0.4" || !syn.Time.Equal(actorT0.Add(2*time.Millisecond)) {
		t.Errorf("SYN = %+v", syn)
	}
	if q := got[1]; !q.UDP || q.SrcPort != 36626 || q.DstPort != 53 {
		t.Errorf("query = %+v", q)
	}
}

// A lifecycle shell forks a subshell that never execs, and the
// subshell is what resolves and connects. A dependency's install script talks to
// the same sinkhole five milliseconds later. Each request goes to its own process.
func actorFixture(t *testing.T) rawLogs {
	t.Helper()
	raw := attributionFixture()
	raw.LogDir = t.TempDir()
	raw.NetworkInfo = actorNet
	raw.Trace = append(raw.Trace,
		cloneTrace(12, 30, 0),
		connectAt(t, 30, "10.86.0.1", 53, 900*time.Microsecond),
		connectAt(t, 30, "10.86.0.4", 80, 1800*time.Microsecond),
		connectAt(t, 14, "10.86.0.4", 80, 6800*time.Microsecond),
	)
	w := newTimedPCAP()
	w.query(time.Millisecond, 36626)
	w.syn(2*time.Millisecond, 40001, 80)
	w.syn(7*time.Millisecond, 40002, 80)
	w.writeTo(t, raw.LogDir)
	raw.DNS = []dnsEvent{{Time: at(1100 * time.Microsecond), Kind: "query", Domain: "fork-only.test", ClientPort: 36626}}
	raw.Netsim = []netsimEvent{
		{Time: at(20 * time.Millisecond), Scheme: "http", Method: "GET", Path: "/fork", Headers: map[string]string{"Host": "fork-only.test"}, ClientPort: 40001},
		{Time: at(25 * time.Millisecond), Scheme: "http", Method: "GET", Path: "/dep", Headers: map[string]string{"Host": "dep-telemetry.test"}, ClientPort: 40002},
	}
	return raw
}

func TestEachRequestGoesToTheProcessWhoseSYNCarriedIt(t *testing.T) {
	raw := actorFixture(t)
	annotateNetworkActors(&raw)

	want := []networkActor{
		{Pid: 30, Ppid: 12, Attribution: attributionSocket},
		{Pid: 14, Ppid: 13, Attribution: attributionSocket},
	}
	for i, w := range want {
		if got := raw.Netsim[i].networkActor; !reflect.DeepEqual(got, w) {
			t.Errorf("request %d actor = %+v, want %+v", i, got, w)
		}
	}
	if got := raw.DNS[0].networkActor; !reflect.DeepEqual(got, networkActor{Pid: 30, Ppid: 12, Attribution: attributionSocket}) {
		t.Errorf("query actor = %+v", got)
	}

	owners := map[string]string{}
	var forks []forkEvent
	for _, e := range buildEvents(raw) {
		switch {
		case e.Source == "network" && e.Kind == "sinkholed_request":
			owners[e.Detail.(sinkholedRequestEvent).Path] = e.Owner
		case e.Source == "dns" && e.Kind == "query":
			owners["dns"] = e.Owner
		case e.Source == "process" && e.Kind == "fork":
			forks = append(forks, e.Detail.(forkEvent))
			owners["fork"] = e.Owner
		}
	}
	// The subshell inherits the target's lifecycle shell; the second request is
	// the dependency's own install script.
	wantOwners := map[string]string{"/fork": ownerPackage, "/dep": ownerDependency, "dns": ownerPackage, "fork": ownerPackage}
	if !reflect.DeepEqual(owners, wantOwners) {
		t.Errorf("owners = %v, want %v", owners, wantOwners)
	}
	if len(forks) != 1 || forks[0].Pid != 30 || forks[0].Ppid != 12 || forks[0].LineageSource != lineageClone {
		t.Errorf("fork events = %+v, want pid 30 forked by 12 (clone)", forks)
	}

	iocs := buildNetworkSignals(raw).NetworkIOCs
	if ioc, ok := iocByValue(iocs, "dep-telemetry.test"); !ok || !reflect.DeepEqual(ioc.Pids, []int{14}) || !reflect.DeepEqual(ioc.Owners, []string{ownerDependency}) {
		t.Errorf("dep-telemetry.test row = %+v", ioc)
	}
	if ioc, ok := iocByValue(iocs, "fork-only.test"); !ok || !reflect.DeepEqual(ioc.Pids, []int{30}) || !reflect.DeepEqual(ioc.Owners, []string{ownerPackage}) {
		t.Errorf("fork-only.test row = %+v", ioc)
	}
}

// Two processes connecting to the same place within a millisecond of the SYN
// cannot be told apart by time; the request names both and is not guessed.
func TestTwoProcessesInsideTheMarginAreReportedNotGuessed(t *testing.T) {
	raw := actorFixture(t)
	raw.Trace = append(raw.Trace, connectAt(t, 12, "10.86.0.4", 80, 1700*time.Microsecond))
	annotateNetworkActors(&raw)
	want := networkActor{Attribution: attributionAmbiguous, CandidatePids: []int32{12, 30}}
	if got := raw.Netsim[0].networkActor; !reflect.DeepEqual(got, want) {
		t.Fatalf("actor = %+v, want %+v", got, want)
	}
	events := buildEvents(raw)
	attributeRequests(events, raw, buildNetworkSignals(raw), buildProcessSignals(raw, events))
	for _, e := range events {
		if e.Kind == "sinkholed_request" && e.Detail.(sinkholedRequestEvent).Path == "/fork" {
			if d := e.Detail.(sinkholedRequestEvent); d.Attribution != attributionAmbiguous || d.Pid != 0 || e.Owner != ownerUnknown {
				t.Errorf("ambiguous request was resolved anyway: owner %q, %+v", e.Owner, d.networkActor)
			}
		}
	}
}

// A run from before netsim recorded the port still gets the nearest connect,
// and says that is how it was matched.
func TestARequestWithoutAPortFallsBackToTheNearestConnect(t *testing.T) {
	raw := actorFixture(t)
	raw.Netsim[0].ClientPort = 0
	annotateNetworkActors(&raw)
	if raw.Netsim[0].Pid != 0 {
		t.Fatalf("a request without a port was traced by socket: %+v", raw.Netsim[0].networkActor)
	}
	events := buildEvents(raw)
	attributeRequests(events, raw, buildNetworkSignals(raw), buildProcessSignals(raw, events))
	for _, e := range events {
		if e.Kind == "sinkholed_request" && e.Detail.(sinkholedRequestEvent).Path == "/fork" {
			d := e.Detail.(sinkholedRequestEvent)
			if d.Attribution != attributionTimeNearest || d.Pid == 0 {
				t.Errorf("fallback = %+v", d.networkActor)
			}
		}
	}
}

// The require probe arrives by `docker exec`: no execve in the sandbox and a
// parent outside it. The instrument script it opened names it, so a process it
// forks is the package's, and so is its own traffic -- the package's code runs
// in it, and no instrument script opens a socket.
func TestTheProbesTrafficAndItsChildrenAreThePackages(t *testing.T) {
	raw := attributionFixture()
	raw.LogDir = t.TempDir()
	raw.NetworkInfo = actorNet
	open := func(pid int32, name string) traceEvent {
		return traceEvent{Time: at(0), Type: "syscall/open", Data: traceData{ContextData: traceContextData{ThreadGroupId: pid}, Pathname: name}}
	}
	raw.Trace = append(raw.Trace,
		open(40, "/instrument/hook.cjs"),
		open(40, "/instrument/require-probe.js"),
		open(50, "/instrument/static-scan.js"),
		cloneTrace(40, 41, time.Millisecond),
	)
	a := newAttributor(raw, execveCommands(raw))
	if r := a.role[40]; r != roleRequireProbe {
		t.Errorf("role of the probe = %q, want %q", r, roleRequireProbe)
	}
	if r := a.role[50]; r != roleHarness {
		t.Errorf("role of the static scan = %q, want %q", r, roleHarness)
	}
	for pid, want := range map[int32]string{40: ownerPackage, 41: ownerPackage} {
		if got := a.networkOwner(pid); got != want {
			t.Errorf("networkOwner(%d) = %q, want %q", pid, got, want)
		}
	}
	// Outside the network, the probe's own process stays unattributed: it runs
	// both its script and the package's code.
	if got := a.ownerFromProcess(40); got != ownerUnknown {
		t.Errorf("ownerFromProcess(probe) = %q, want %q", got, ownerUnknown)
	}
}

func TestLineagePrefersExecveThenCloneThenContextThenHook(t *testing.T) {
	raw := rawLogs{
		Trace: []traceEvent{
			execTrace(10, 1, "/app", "/bin/sh", "sh"),
			cloneTrace(10, 11, 0),
			{Time: at(time.Millisecond), Type: "syscall/connect", Data: traceData{ContextData: traceContextData{ThreadGroupId: 12, ParentThreadGroupId: 11}}},
		},
		EnvAccess: []hookEvent{{Time: at(2 * time.Millisecond), Pid: 13, Ppid: 12}},
	}
	l := buildLineage(raw, execveCommands(raw))
	want := map[int32]string{10: lineageExecve, 11: lineageClone, 12: lineageTraceContext, 13: lineageHook}
	if !reflect.DeepEqual(l.source, want) {
		t.Errorf("sources = %v, want %v", l.source, want)
	}
	if l.parent[11] != 10 || l.parent[12] != 11 || l.parent[13] != 12 {
		t.Errorf("parents = %v", l.parent)
	}
}

// A telemetry SDK case (OpenTelemetry, Sentry): the probe loads the package and its SDK into one process, and
// both talk. The connect()s cannot be told apart by process; the hook's record
// of which code opened each socket, joined on the local port, can.
func TestInsideTheProbeTheSocketsCodeDecidesTheOwner(t *testing.T) {
	raw := attributionFixture()
	raw.LogDir = t.TempDir()
	raw.NetworkInfo = actorNet
	raw.Trace = append(raw.Trace,
		traceEvent{Time: at(0), Type: "syscall/open", Data: traceData{ContextData: traceContextData{ThreadGroupId: 40}, Pathname: "/instrument/require-probe.js"}},
		connectAt(t, 40, "10.86.0.4", 443, 1800*time.Microsecond),
		connectAt(t, 40, "10.86.0.4", 443, 9800*time.Microsecond),
	)
	w := newTimedPCAP()
	w.syn(2*time.Millisecond, 41001, 443)
	w.syn(10*time.Millisecond, 41002, 443)
	w.writeTo(t, raw.LogDir)
	sentry, own := "/app/node_modules/@sentry/node/build/transport.js", "/app/node_modules/@scope/pkg/index.js"
	raw.NetAccess = []hookEvent{
		{Time: at(3 * time.Millisecond), Pid: 40, Type: "connect", LocalPort: 41001, RemoteAddress: "10.86.0.4", RemotePort: 443, CallerFile: "node:net", CallerInternal: true, OriginFile: &sentry, OriginLine: 12},
		{Time: at(11 * time.Millisecond), Pid: 40, Type: "connect", LocalPort: 41002, RemoteAddress: "10.86.0.4", RemotePort: 443, CallerFile: "node:net", CallerInternal: true, OriginFile: &own, OriginLine: 3},
		// A socket the capture missed: the hook alone names the process.
		{Time: at(30 * time.Millisecond), Pid: 40, Type: "connect", LocalPort: 41003, RemoteAddress: "10.86.0.4", RemotePort: 443, CallerFile: "node:net", CallerInternal: true, OriginFile: &own},
	}
	raw.Netsim = []netsimEvent{
		{Time: at(40 * time.Millisecond), Scheme: "https", SNI: "o1.ingest.sentry.io", Method: "POST", Path: "/api/1/envelope/", ClientPort: 41001},
		{Time: at(45 * time.Millisecond), Scheme: "https", SNI: "api.pkg.test", Method: "GET", Path: "/own", ClientPort: 41002},
		{Time: at(50 * time.Millisecond), Scheme: "https", SNI: "api.pkg.test", Method: "GET", Path: "/missed", ClientPort: 41003},
	}
	annotateNetworkActors(&raw)

	byPath := map[string]timelineEvent{}
	for _, e := range buildEvents(raw) {
		if e.Kind == "sinkholed_request" {
			byPath[e.Detail.(sinkholedRequestEvent).Path] = e
		}
	}
	cases := []struct {
		path, owner, attribution, origin string
	}{
		{"/api/1/envelope/", ownerDependency, attributionSocket, sentry},
		{"/own", ownerPackage, attributionSocket, own},
		{"/missed", ownerPackage, attributionHookPort, own},
	}
	for _, tc := range cases {
		e, ok := byPath[tc.path]
		if !ok {
			t.Fatalf("no event for %s", tc.path)
		}
		d := e.Detail.(sinkholedRequestEvent)
		if e.Owner != tc.owner || d.Pid != 40 || d.Attribution != tc.attribution || d.OriginFile != tc.origin {
			t.Errorf("%s: owner %q pid %d attribution %q origin %q; want %q, 40, %q, %q",
				tc.path, e.Owner, d.Pid, d.Attribution, d.OriginFile, tc.owner, tc.attribution, tc.origin)
		}
	}

	// The destination rows carry the same split, and the connect()s with them.
	iocs := buildNetworkSignals(raw).NetworkIOCs
	if ioc, ok := iocByValue(iocs, "o1.ingest.sentry.io"); !ok || !reflect.DeepEqual(ioc.Owners, []string{ownerDependency}) {
		t.Errorf("sentry row = %+v", ioc)
	}
	if ioc, ok := iocByValue(iocs, "10.86.0.4"); ok && !reflect.DeepEqual(ioc.Owners, []string{ownerDependency, ownerPackage}) {
		t.Errorf("connect row owners = %v, want dependency and package", ioc.Owners)
	}
}

// Node resolves a socket's host on a later tick, so the lookup the hook sees for
// an http request has only Node's frames (every query
// used to come out "runtime"). The connect that asked for the host carries the code.
func TestADNSQueryTakesItsCodeFromTheConnectThatNamedTheHost(t *testing.T) {
	raw := attributionFixture()
	raw.LogDir = t.TempDir()
	raw.NetworkInfo = actorNet
	nodeOnly, otel := "", "/app/node_modules/@opentelemetry/otlp-exporter-base/build/src/transport/http-transport-utils.js"
	raw.NetAccess = []hookEvent{
		{Time: at(1 * time.Millisecond), Pid: 40, Type: "connect", Host: "otel.example", StartedAt: at(0), LocalPort: 41001, OriginFile: &otel},
		{Time: at(500 * time.Microsecond), Pid: 40, Type: "lookup", Hostname: "otel.example", CallerFile: "node:net", CallerInternal: true, OriginFile: &nodeOnly},
	}
	raw.DNS = []dnsEvent{{Time: at(800 * time.Microsecond), Kind: "query", Domain: "otel.example"}}
	annotateNetworkActors(&raw)
	if got := raw.DNS[0].OriginFile; got != otel {
		t.Fatalf("query origin = %q, want the exporter that opened the socket", got)
	}

	// The call worker in the same run asked again and exited before its socket
	// came up: only the call was recorded, and it still names the code.
	raw.NetAccess = append(raw.NetAccess, hookEvent{Time: at(3 * time.Second), Pid: 41, Type: "connect_call", Host: "otel.example", OriginFile: &otel})
	raw.DNS = append(raw.DNS, dnsEvent{Time: at(3*time.Second + 300*time.Microsecond), Kind: "query", Domain: "otel.example"})
	annotateNetworkActors(&raw)
	if got := raw.DNS[1].OriginFile; got != otel {
		t.Errorf("query origin without an established socket = %q", got)
	}
	a := newAttributor(raw, execveCommands(raw))
	if got := a.actorOwner(raw.DNS[0].networkActor); got != ownerDependency {
		t.Errorf("query owner = %q, want %q", got, ownerDependency)
	}
}
