package main

import (
	"encoding/json"
	"sort"
	"testing"
)

func iocByValue(iocs []networkIOC, value string) (networkIOC, bool) {
	for _, ioc := range iocs {
		if ioc.Value == value {
			return ioc, true
		}
	}
	return networkIOC{}, false
}

// The whole point of the array: four signals that each saw the same destination
// become one row that names it, instead of four counts that do not.
func TestBuildNetworkIOCsJoinsEverySignalOnOneDestination(t *testing.T) {
	raw := rawLogs{DNS: []dnsEvent{
		{Time: "2026-09-22T00:00:01Z", Kind: "query", Domain: "evil.example.com"},
		{Time: "2026-09-22T00:00:01Z", Kind: "reply", Domain: "evil.example.com", Address: "10.87.0.4"},
	}}
	signals := networkSignals{
		SNIRecords:        []sniRecord{{Src: "10.87.0.2", Dst: "10.87.0.4", SrcPort: 40000, DstPort: 443, SNI: "evil.example.com"}},
		SinkholedRequests: []sinkholedRequest{{Time: "2026-09-22T00:00:03Z", Scheme: "https", SNI: "evil.example.com", Host: "evil.example.com", Method: "POST", Path: "/collect", BodySHA256: "abc123", ExfilPatternHits: []string{"aws_credentials"}}},
	}

	iocs := buildNetworkIOCs(raw, signals, map[string]bool{})
	ioc, ok := iocByValue(iocs, "evil.example.com")
	if !ok {
		t.Fatalf("no IoC for evil.example.com; got %+v", iocs)
	}
	if ioc.Type != "domain" || ioc.Classification != "external" {
		t.Errorf("type/classification = %q/%q, want domain/external", ioc.Type, ioc.Classification)
	}
	want := []string{"dns_query", "sinkholed_request", "tls_sni"}
	if len(ioc.ObservedVia) != len(want) {
		t.Fatalf("observed_via = %v, want %v", ioc.ObservedVia, want)
	}
	for i := range want {
		if ioc.ObservedVia[i] != want[i] {
			t.Fatalf("observed_via = %v, want %v", ioc.ObservedVia, want)
		}
	}
	if len(ioc.Ports) != 1 || ioc.Ports[0] != 443 {
		t.Errorf("ports = %v, want [443]", ioc.Ports)
	}
	if len(ioc.Paths) != 1 || ioc.Paths[0] != "/collect" {
		t.Errorf("paths = %v, want [/collect]", ioc.Paths)
	}
	if len(ioc.ResolvedIPs) != 1 || ioc.ResolvedIPs[0] != "10.87.0.4" {
		t.Errorf("resolved_ips = %v, want [10.87.0.4]", ioc.ResolvedIPs)
	}
	if len(ioc.SensitivePatternHits) != 1 || ioc.SensitivePatternHits[0] != "aws_credentials" {
		t.Errorf("sensitive_pattern_hits = %v", ioc.SensitivePatternHits)
	}
	if ioc.FirstSeen != "2026-09-22T00:00:01Z" || ioc.LastSeen != "2026-09-22T00:00:03Z" {
		t.Errorf("seen window = %q..%q", ioc.FirstSeen, ioc.LastSeen)
	}
	if ioc.ReachedRealDestination {
		t.Error("reached_real_destination must stay false: the sinkhole answered, not the host")
	}
}

// A DNS reply is the resolver answering, not the package trying again. Counting
// it would make every resolved domain look like two attempts.
func TestBuildNetworkIOCsDoesNotCountDNSRepliesAsAttempts(t *testing.T) {
	raw := rawLogs{DNS: []dnsEvent{
		{Time: "2026-09-22T00:00:01Z", Kind: "query", Domain: "evil.example.com"},
		{Time: "2026-09-22T00:00:01Z", Kind: "reply", Domain: "evil.example.com", Address: "10.87.0.4"},
		{Time: "2026-09-22T00:00:02Z", Kind: "reply", Domain: "evil.example.com", Address: "10.87.0.5"},
	}}
	ioc, ok := iocByValue(buildNetworkIOCs(raw, networkSignals{}, map[string]bool{}), "evil.example.com")
	if !ok {
		t.Fatal("no IoC for evil.example.com")
	}
	if ioc.Attempts != 1 {
		t.Errorf("attempts = %d, want 1 (one query; two replies are context)", ioc.Attempts)
	}
	if len(ioc.ResolvedIPs) != 2 {
		t.Errorf("resolved_ips = %v, want both answers kept", ioc.ResolvedIPs)
	}
}

// The registry and this run's own gateway/sinkhole are labelled, not dropped:
// "the package talked to the registry" is still worth being able to see, and
// silently removing rows makes the array impossible to audit against the raw
// logs it was built from.
func TestBuildNetworkIOCsLabelsRegistryAndInfrastructureWithoutDroppingThem(t *testing.T) {
	raw := rawLogs{DNS: []dnsEvent{{Time: "2026-09-22T00:00:01Z", Kind: "query", Domain: "registry.npmjs.org"}}}
	signals := networkSignals{RawConnectTargets: []rawConnectTarget{
		{Time: "2026-09-22T00:00:02Z", IP: "10.87.0.1", Port: 53},
		{Time: "2026-09-22T00:00:03Z", IP: "45.9.12.7", Port: 8080},
	}}
	iocs := buildNetworkIOCs(raw, signals, map[string]bool{"10.87.0.1": true})

	got := map[string]string{}
	for _, ioc := range iocs {
		got[ioc.Value] = ioc.Classification
	}
	for value, want := range map[string]string{"registry.npmjs.org": "registry", "10.87.0.1": "infrastructure", "45.9.12.7": "external"} {
		if got[value] != want {
			t.Errorf("%s classified %q, want %q", value, got[value], want)
		}
	}
	if external := externalIOCs(iocs); len(external) != 1 || external[0].Value != "45.9.12.7" {
		t.Errorf("externalIOCs = %+v, want only the hardcoded IP", external)
	}
	// The registry is the one destination the sandbox lets out for real, so it is
	// the one row where this may be true. Reporting false here would tell a reader
	// the install never contacted the registry, which is the opposite of the truth.
	for _, ioc := range iocs {
		want := ioc.Classification == "registry"
		if ioc.ReachedRealDestination != want {
			t.Errorf("%s reached_real_destination = %v, want %v", ioc.Value, ioc.ReachedRealDestination, want)
		}
	}
	// External rows sort first so the destinations a reader came for lead.
	if iocs[0].Classification != "external" {
		t.Errorf("first row is %q, want external first", iocs[0].Classification)
	}
}

// Regression: the registry's CDN answered twelve
// addresses for registry.npmjs.org, connect() hit every one, and all twelve
// landed in the external list -- so npm's own download drowned out the three
// destinations the package actually chose.
func TestBuildNetworkIOCsClassifiesRegistryCDNAddresses(t *testing.T) {
	raw := rawLogs{DNS: []dnsEvent{
		{Time: "2026-09-23T03:06:06Z", Kind: "query", Domain: "registry.npmjs.org"},
		{Time: "2026-09-23T03:06:06Z", Kind: "reply", Domain: "registry.npmjs.org", Address: "104.16.5.34"},
		{Time: "2026-09-23T03:06:06Z", Kind: "reply", Domain: "registry.npmjs.org", Address: "104.16.9.34"},
	}}
	signals := networkSignals{RawConnectTargets: []rawConnectTarget{
		{Time: "2026-09-23T03:06:07Z", IP: "104.16.5.34", Port: 443},
		{Time: "2026-09-23T03:06:07Z", IP: "104.16.9.34", Port: 443},
		{Time: "2026-09-23T03:06:08Z", IP: "203.0.113.77", Port: 8080},
	}}
	iocs := buildNetworkIOCs(raw, signals, map[string]bool{})

	external := externalIOCs(iocs)
	if len(external) != 1 || external[0].Value != "203.0.113.77" {
		t.Fatalf("externalIOCs = %+v, want only the package's own hardcoded address", external)
	}
	for _, value := range []string{"104.16.5.34", "104.16.9.34"} {
		ioc, ok := iocByValue(iocs, value)
		if !ok || ioc.Classification != "registry" {
			t.Errorf("%s classified %q, want registry", value, ioc.Classification)
		}
		if !ioc.ReachedRealDestination {
			t.Errorf("%s reached_real_destination = false; the registry is the one destination that is reached", value)
		}
	}
}

// A plaintext request carries no SNI. Before Host existed, this destination
// appeared nowhere in the extracted signals -- only a bare path.
func TestBuildNetworkIOCsFindsPlainHTTPDestinationFromHostHeader(t *testing.T) {
	event := netsimEvent{Time: "2026-09-22T00:00:04Z", Scheme: "http", Method: "POST", Path: "/collect", Headers: map[string]string{"hOsT": "evil.example.com:8080"}}
	if host := hostOf(event); host != "evil.example.com" {
		t.Fatalf("hostOf = %q, want evil.example.com (case-insensitive header, port stripped)", host)
	}
	signals := networkSignals{SinkholedRequests: []sinkholedRequest{{Time: event.Time, Scheme: "http", Host: hostOf(event), Method: "POST", Path: "/collect"}}}
	ioc, ok := iocByValue(buildNetworkIOCs(rawLogs{}, signals, map[string]bool{}), "evil.example.com")
	if !ok {
		t.Fatal("plain-HTTP destination did not reach network_iocs")
	}
	if len(ioc.Schemes) != 1 || ioc.Schemes[0] != "http" {
		t.Errorf("schemes = %v, want [http]", ioc.Schemes)
	}
}

// Empty slices, not nulls, and a key set a consumer can rely on.
func TestNetworkIOCJSONShape(t *testing.T) {
	signals := networkSignals{RawConnectTargets: []rawConnectTarget{{Time: "2026-09-22T00:00:01Z", IP: "45.9.12.7", Port: 8080}}}
	iocs := buildNetworkIOCs(rawLogs{}, signals, map[string]bool{})
	blob, err := json.Marshal(iocs[0])
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(blob, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	want := []string{
		"attempts", "body_sha256", "classification", "first_seen", "last_seen", "methods",
		"observed_via", "owners", "paths", "pids", "ports", "reached_real_destination", "resolved_ips",
		"schemes", "scope", "sensitive_pattern_hits", "type", "value",
	}
	got := make([]string, 0, len(decoded))
	for k := range decoded {
		got = append(got, k)
	}
	sort.Strings(got)
	if len(got) != len(want) {
		t.Fatalf("keys = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("keys = %v, want %v", got, want)
		}
	}
	for _, key := range []string{"methods", "paths", "schemes", "resolved_ips", "body_sha256", "sensitive_pattern_hits"} {
		if decoded[key] == nil {
			t.Errorf("%s marshalled as null, want []", key)
		}
	}
}

func TestDescribeIOCsCapsAndLabels(t *testing.T) {
	iocs := []networkIOC{
		{Value: "evil.example.com", Ports: []int{443}, Paths: []string{"/collect"}},
		{Value: "45.9.12.7", Ports: []int{8080}},
		{Value: "c.example.com"},
	}
	if got, want := describeIOCs(iocs, 5), "evil.example.com:443 /collect, 45.9.12.7:8080, c.example.com"; got != want {
		t.Errorf("describeIOCs = %q, want %q", got, want)
	}
	if got, want := describeIOCs(iocs, 1), "evil.example.com:443 /collect, +2 more"; got != want {
		t.Errorf("capped describeIOCs = %q, want %q", got, want)
	}
}

func TestAddressScope(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1":                scopeLoopback,
		"0:0:0:0:0:0:0:1":          scopeLoopback,
		"localhost:3000":           scopeLoopback,
		"10.1.2.3":                 scopePrivate,
		"192.168.0.10":             scopePrivate,
		"printer.local":            scopePrivate,
		"169.254.10.1":             scopeLinkLocal,
		"169.254.169.254":          scopeMetadata,
		"metadata.google.internal": scopeMetadata,
		"8.8.8.8":                  scopePublic,
		"webhook.site":             scopePublic,
	}
	for in, want := range cases {
		if got := addressScope(in); got != want {
			t.Errorf("addressScope(%q) = %q, want %q", in, got, want)
		}
	}
}

// A loopback health check or a LAN default is not an external destination,
// and connecting to one without DNS is not a way around the resolver.
func TestLocalDestinationsAreNotExternal(t *testing.T) {
	acc := &iocAccumulator{byKey: map[string]*networkIOC{}, infraIPs: map[string]bool{}, registryIPs: map[string]bool{}}
	for value, want := range map[string]string{
		"192.168.1.5": "local", "localhost": "local", "169.254.169.254": "metadata", "evil.example": "external",
	} {
		if got := acc.classify("domain", value); got != want {
			t.Errorf("classify(%q) = %q, want %q", value, got, want)
		}
	}
}

func TestDynamicAbsenceOnlyWhenObservationComplete(t *testing.T) {
	if got := buildDynamicAbsence(false, map[string]int{}); got != nil {
		t.Fatalf("incomplete run must say nothing, got %+v", got)
	}
	got := buildDynamicAbsence(true, map[string]int{"external_network_iocs": 0, "exported_functions_called": 7})
	if got == nil || !got.NoExternalNetwork || !got.NoCredentialTransmission || got.ExportedFunctionsCalled != 7 {
		t.Fatalf("absence = %+v", got)
	}
	if buildDynamicAbsence(true, map[string]int{"canary_to_third_party": 1}).NoCredentialTransmission {
		t.Fatal("a third-party canary transmission is not an absence")
	}
}
