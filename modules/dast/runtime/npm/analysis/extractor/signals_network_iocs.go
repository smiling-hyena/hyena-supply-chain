package main

import (
	"sort"
	"strings"
)

// networkIOC is one destination this package tried to reach, folded together
// from every place that destination showed up: the DNS query that asked for it,
// the TLS ClientHello that named it, the sinkholed request that carried a body
// to it, and the connect() that aimed at its address.
//
// It exists because the rest of network_signals.json answers "how many" and
// never "where". A reader was told "3 sinkholed requests, 1 hardcoded-IP
// connect" and had to join four arrays by hand to find out which host that was.
//
// What it is NOT: proof that anything was sent anywhere. Every destination here
// was intercepted -- the sinkhole answered, the real host never did (see
// netsim.py and dast-sinkhole-nat.sh), which is what ReachedRealDestination
// records per row. "IoC" here means "an address this package aimed at", not "an
// address known to be malicious": nothing in this repo consults reputation, and
// Classification only separates the package's own targets from the sandbox's
// plumbing and the registry it legitimately installs from.
type networkIOC struct {
	Type  string `json:"type"`  // "domain" or "ip"
	Value string `json:"value"` // the hostname or dotted quad itself
	// "external"       -- the package's own target, the rows worth reading
	// "registry"       -- npm's registry, reached for real; every install has it.
	//                     Covers both the hostname and every address this run's
	//                     DNS answered for it (see registryAnswerIPs -- the CDN
	//                     hands out a dozen, and connect() sees all of them).
	// "infrastructure" -- this run's gateway/container/sinkhole addresses
	// "metadata"       -- a cloud instance-metadata endpoint
	// "local"          -- loopback, private or link-local: cannot reach a third party
	Classification string `json:"classification"`
	// Address range of the destination (signals_address_scope.go): loopback,
	// private, link_local, metadata or public.
	Scope string `json:"scope"`
	// Which signal each observation came from: dns_query, tls_sni,
	// sinkholed_request, connect. A destination seen only via connect had no
	// DNS lookup behind it, which is itself the finding.
	ObservedVia          []string `json:"observed_via"`
	Ports                []int    `json:"ports"`
	Schemes              []string `json:"schemes"`
	Methods              []string `json:"methods"`
	Paths                []string `json:"paths"`
	ResolvedIPs          []string `json:"resolved_ips"`
	BodySHA256           []string `json:"body_sha256"`
	SensitivePatternHits []string `json:"sensitive_pattern_hits"`
	// The processes that looked this destination up, connected to it or sent it
	// a request, and whose they were (package, dependency, installer, harness,
	// runtime, unknown). A destination reached by a dependency's telemetry and
	// one reached by the package itself read differently.
	Pids   []int    `json:"pids"`
	Owners []string `json:"owners"`
	// Lexicographic min/max of the UTC ISO-8601 stamps carried by the
	// observations above. Those stamps come from three different clocks
	// (dnsmasq via docker logs, netsim, gVisor), so they order reliably to the
	// second and not below it. Empty when no contributing source was timed --
	// sni_records carry no timestamp at all.
	FirstSeen string `json:"first_seen"`
	LastSeen  string `json:"last_seen"`
	Attempts  int    `json:"attempts"`
	// False for everything the sinkhole answers, which is everything except the
	// registry: dnsmasq resolves registry.npmjs.org for real and the NAT chain
	// RETURNs on the allowed-registry ipset, so that traffic genuinely leaves.
	// Stated per row rather than in a footnote so a row lifted out of this file
	// on its own still says whether anything left the sandbox.
	ReachedRealDestination bool `json:"reached_real_destination"`
}

// The one domain the sandbox resolves for real (sandbox/dnsmasq/entrypoint.sh's
// --server=/registry.npmjs.org/ and the allowed-registry ipset). Traffic to it
// is npm doing its job, not the package reaching out, so it is labelled rather
// than counted as a finding -- and labelled rather than dropped, because "the
// package talked to the registry itself" is still something a reader may want
// to see.
var registryHosts = map[string]bool{"registry.npmjs.org": true}

// hostOf is the host a captured request was addressed to: its TLS SNI, else the
// plain-HTTP Host header. Without the header fallback a plain-HTTP POST has no
// destination anywhere in the extracted signals -- netsim.json records the
// header, but sinkholedRequest used to drop it, so `http://evil.tld/collect`
// arrived here as a bare path with an empty SNI. Mirrors PyPI's
// sinkhole.capture_host, which already did this.
func hostOf(n netsimEvent) string {
	if n.SNI != "" {
		return n.SNI
	}
	for key, value := range n.Headers {
		if strings.EqualFold(key, "Host") {
			return strings.SplitN(value, ":", 2)[0]
		}
	}
	return ""
}

type iocAccumulator struct {
	byKey       map[string]*networkIOC
	infraIPs    map[string]bool
	registryIPs map[string]bool
}

func (a *iocAccumulator) classify(kind, value string) string {
	if kind == "ip" {
		if isInfraIP(value, a.infraIPs) {
			return "infrastructure"
		}
		if a.registryIPs[value] {
			return "registry"
		}
	}
	if kind == "domain" && registryHosts[value] {
		return "registry"
	}
	switch addressScope(value) {
	case scopeMetadata:
		return "metadata"
	case scopeLoopback, scopePrivate, scopeLinkLocal:
		return "local"
	}
	return "external"
}

// registryAnswerIPs: the addresses this run's DNS actually answered for a
// registry host. The registry is behind a CDN, so its addresses are neither
// fixed nor knowable in advance -- one registry name can resolve to several
// addresses, and connect() lands on each of them.
// Without this they all classify as "external" and npm's own downloads swamp
// the destinations the package chose.
//
// Derived the same way the sandbox's own allowlist is: dast-sinkhole-nat.sh
// exempts the registry via an ipset that dnsmasq fills from real resolutions,
// for exactly the same reason.
func registryAnswerIPs(dns []dnsEvent) map[string]bool {
	ips := map[string]bool{}
	for _, d := range dns {
		if d.Kind == "reply" && registryHosts[d.Domain] && ipv4Re.MatchString(d.Address) {
			ips[d.Address] = true
		}
	}
	return ips
}

// observe folds one sighting into the destination's row, creating it on first
// use. source is the signal it came from; ts may be empty for untimed sources.
func (a *iocAccumulator) observe(kind, value, source, ts string) *networkIOC {
	if value == "" {
		return nil
	}
	key := kind + "|" + value
	ioc, ok := a.byKey[key]
	if !ok {
		classification := a.classify(kind, value)
		ioc = &networkIOC{
			Type: kind, Value: value, Classification: classification, Scope: addressScope(value),
			// Only the registry is let through to the real internet; every other
			// destination is answered by netsim. See dast-sinkhole-nat.sh.
			ReachedRealDestination: classification == "registry",
		}
		a.byKey[key] = ioc
	}
	ioc.ObservedVia = appendUnique(ioc.ObservedVia, source)
	ioc.Attempts++
	if ts != "" {
		if ioc.FirstSeen == "" || ts < ioc.FirstSeen {
			ioc.FirstSeen = ts
		}
		if ts > ioc.LastSeen {
			ioc.LastSeen = ts
		}
	}
	return ioc
}

// actedBy records who made one observation of the destination.
func (ioc *networkIOC) actedBy(pid int32, owner string) {
	if ioc == nil || pid <= 0 {
		return
	}
	ioc.Pids = appendUniqueInt(ioc.Pids, int(pid))
	ioc.Owners = appendUnique(ioc.Owners, owner)
}

func appendUnique(list []string, value string) []string {
	if value == "" {
		return list
	}
	for _, existing := range list {
		if existing == value {
			return list
		}
	}
	return append(list, value)
}

func appendUniqueInt(list []int, value int) []int {
	for _, existing := range list {
		if existing == value {
			return list
		}
	}
	return append(list, value)
}

// buildNetworkIOCs joins the already-extracted network signals by destination.
// It derives nothing new: every field traces back to a row in the same file, so
// a reader can always go from an IoC to the raw observation behind it.
func buildNetworkIOCs(raw rawLogs, n networkSignals, infraIPs map[string]bool) []networkIOC {
	acc := &iocAccumulator{byKey: map[string]*networkIOC{}, infraIPs: infraIPs, registryIPs: registryAnswerIPs(raw.DNS)}

	for i, d := range raw.DNS {
		switch d.Kind {
		case "query":
			owner := ""
			if i < len(n.DNSQueries) { // the same records, with the owner filled
				owner = n.DNSQueries[i].Owner
			}
			acc.observe("domain", d.Domain, "dns_query", d.Time).actedBy(d.Pid, owner)
		case "reply":
			// A reply is not an attempt by the package -- it is the resolver
			// answering one. Recorded as context on the domain's row without
			// incrementing Attempts, and only when the domain was also queried.
			if ioc, ok := acc.byKey["domain|"+d.Domain]; ok && ipv4Re.MatchString(d.Address) {
				ioc.ResolvedIPs = appendUnique(ioc.ResolvedIPs, d.Address)
			}
		}
	}

	for _, r := range n.SNIRecords {
		if ioc := acc.observe("domain", r.SNI, "tls_sni", ""); ioc != nil {
			ioc.Ports = appendUniqueInt(ioc.Ports, int(r.DstPort))
			ioc.Schemes = appendUnique(ioc.Schemes, "https")
		}
	}

	for _, req := range n.SinkholedRequests {
		ioc := acc.observe("domain", req.Host, "sinkholed_request", req.Time)
		if ioc == nil {
			continue
		}
		ioc.actedBy(req.Pid, req.Owner)
		ioc.Schemes = appendUnique(ioc.Schemes, req.Scheme)
		ioc.Methods = appendUnique(ioc.Methods, req.Method)
		ioc.Paths = appendUnique(ioc.Paths, req.Path)
		ioc.BodySHA256 = appendUnique(ioc.BodySHA256, req.BodySHA256)
		for _, hit := range req.ExfilPatternHits {
			ioc.SensitivePatternHits = appendUnique(ioc.SensitivePatternHits, hit)
		}
	}

	for _, t := range n.RawConnectTargets {
		if ioc := acc.observe("ip", t.IP, "connect", t.Time); ioc != nil {
			ioc.Ports = appendUniqueInt(ioc.Ports, int(t.Port))
			ioc.actedBy(t.Pid, t.Owner)
		}
	}

	iocs := make([]networkIOC, 0, len(acc.byKey))
	for _, ioc := range acc.byKey {
		sort.Strings(ioc.ObservedVia)
		sort.Ints(ioc.Ports)
		sort.Strings(ioc.Schemes)
		sort.Strings(ioc.Methods)
		sort.Strings(ioc.Paths)
		sort.Strings(ioc.ResolvedIPs)
		sort.Strings(ioc.BodySHA256)
		sort.Strings(ioc.SensitivePatternHits)
		sort.Ints(ioc.Pids)
		sort.Strings(ioc.Owners)
		ioc.Pids = orEmpty(ioc.Pids)
		ioc.Owners = orEmpty(ioc.Owners)
		ioc.ObservedVia = orEmpty(ioc.ObservedVia)
		ioc.Ports = orEmpty(ioc.Ports)
		ioc.Schemes = orEmpty(ioc.Schemes)
		ioc.Methods = orEmpty(ioc.Methods)
		ioc.Paths = orEmpty(ioc.Paths)
		ioc.ResolvedIPs = orEmpty(ioc.ResolvedIPs)
		ioc.BodySHA256 = orEmpty(ioc.BodySHA256)
		ioc.SensitivePatternHits = orEmpty(ioc.SensitivePatternHits)
		iocs = append(iocs, *ioc)
	}
	// External first, then by value: the rows a reader came for are at the top,
	// and the order is stable across two runs over the same logs.
	rank := map[string]int{"external": 0, "metadata": 1, "registry": 2, "local": 3, "infrastructure": 4}
	sort.Slice(iocs, func(i, j int) bool {
		if rank[iocs[i].Classification] != rank[iocs[j].Classification] {
			return rank[iocs[i].Classification] < rank[iocs[j].Classification]
		}
		if iocs[i].Value != iocs[j].Value {
			return iocs[i].Value < iocs[j].Value
		}
		return iocs[i].Type < iocs[j].Type
	})
	return iocs
}

// externalIOCs is the subset worth putting in a summary: the package's own
// targets, with the registry and this run's own plumbing left out.
func externalIOCs(iocs []networkIOC) []networkIOC {
	var out []networkIOC
	for _, ioc := range iocs {
		if ioc.Classification == "external" {
			out = append(out, ioc)
		}
	}
	return out
}

func iocClassCount(iocs []networkIOC, classification string) int {
	n := 0
	for _, ioc := range iocs {
		if ioc.Classification == classification {
			n++
		}
	}
	return n
}
