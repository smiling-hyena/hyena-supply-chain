package main

import (
	"math"
	"net"
	"regexp"
	"sort"
	"strings"
)

var exfilBodyPatterns = map[string]*regexp.Regexp{
	"aws_credentials":    regexp.MustCompile(`(?i)aws_secret_access_key|aws_access_key_id`),
	"private_key_block":  regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
	"npm_token":          regexp.MustCompile(`npm_[a-zA-Z0-9]{30,}`),
	"npmrc_auth_field":   regexp.MustCompile(`(?i)_authToken`),
	"generic_secret_key": regexp.MustCompile(`(?i)"(password|api[_-]?key|secret|token)"\s*:`),
	"etc_passwd_leak":    regexp.MustCompile(`root:.*:0:0:`),
	"env_dump":           regexp.MustCompile(`(?i)"env"\s*:\s*\{`),
}

// exfilPatternHits names the sensitive-data patterns this one sinkholed
// request body/path matched. A hit is a *lead for review*, never a verdict:
// the pattern says "this request looked like it carried a secret", not "a
// secret left the sandbox" (nothing ever leaves -- see netsim). Callers that
// roll signals up must keep it as review state, not as an attack finding.
// Sorted so two runs over the same body produce the same list.
func exfilPatternHits(n netsimEvent) []string {
	haystack := n.Body + " " + n.Path
	var hits []string
	for name, re := range exfilBodyPatterns {
		if re.MatchString(haystack) {
			hits = append(hits, name)
		}
	}
	sort.Strings(hits)
	return hits
}

var ipv4Re = regexp.MustCompile(`^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$`)

// Addresses that belong to the sandbox's own control plane, not something a
// package "reached" in any meaningful sense. These used to be fixed constants
// (a single shared docker network); each run now gets its own IPAM-assigned
// subnet (see run.sh), so this is built per-run from network-info.json instead.
// Falls back to the old fixed values for logs from before that file existed.
//
// Loopback is not listed here: a string key only matched the one spelling
// `127.0.0.1`, and the trace writes IPv6 loopback in its expanded form
// `0:0:0:0:0:0:0:1`, so those connects were reported as DNS-free "bypass"
// attempts. isInfraIP answers loopback by asking the address, not its spelling.
func buildInfraIPs(info networkInfo) map[string]bool {
	addresses := map[string]bool{}
	if info.GatewayIP == "" && info.ContainerIP == "" && info.NetsimIP == "" {
		addresses["172.30.0.1"] = true
		addresses["172.30.0.3"] = true
		addresses["172.30.0.4"] = true
		return addresses
	}
	for _, ip := range []string{info.GatewayIP, info.ContainerIP, info.NetsimIP} {
		if ip != "" {
			addresses[ip] = true
		}
	}
	return addresses
}

// isInfraIP reports whether a destination belongs to this run's own plumbing
// rather than to the package. Loopback in any spelling -- 127.0.0.0/8, `::1`, or
// the expanded `0:0:0:0:0:0:0:1` the trace writes -- cannot carry data off the
// machine. An address net.ParseIP cannot parse is left to the explicit list.
func isInfraIP(ip string, infra map[string]bool) bool {
	if infra[ip] {
		return true
	}
	parsed := net.ParseIP(ip)
	return parsed != nil && parsed.IsLoopback()
}

type sinkholedRequest struct {
	Time            string  `json:"time"`
	Stage           string  `json:"stage"`
	ParentChain     []int32 `json:"parent_chain,omitempty"`
	LineageComplete bool    `json:"lineage_complete"`
	// Scheme is what the sinkhole answered on, so "http" here means the request
	// itself was plaintext -- and a plaintext request carries no SNI, which is
	// why Host exists: see hostOf. Without it a plain-HTTP exfil destination
	// appeared nowhere in the extracted signals at all.
	Scheme               string   `json:"scheme"`
	SNI                  string   `json:"sni"`
	Host                 string   `json:"host"`
	Method               string   `json:"method"`
	Path                 string   `json:"path"`
	BodyPreview          string   `json:"body_preview"`
	BodySHA256           string   `json:"body_sha256,omitempty"`
	ExfilPatternHits     []string `json:"exfil_pattern_hits,omitempty"`
	Carries              []string `json:"carries"`
	BodyDecoded          any      `json:"body_decoded,omitempty"`
	DownloadsExecutable  bool     `json:"downloads_executable"`
	DownloadVerification string   `json:"download_verification"`
	// Planted canary values found in this request, and whether each went to
	// its own service (signals_canary.go). The value, not a field name, is
	// what shows a secret was carried.
	CanaryHits []canaryHit `json:"canary_hits,omitempty"`
	// Which process made it, and whose that process is.
	networkActor
	Owner string `json:"owner,omitempty"`
}

type domainEntropyEntry struct {
	Domain  string  `json:"domain"`
	Entropy float64 `json:"entropy"`
}

type rawConnectTarget struct {
	Time  string `json:"time"`
	Stage string `json:"stage"`
	// ParentChain is the process lineage the trace knows for pid; LineageComplete says
	// whether it reached PID 1 (a missing link means the owner may be understated).
	ParentChain     []int32 `json:"parent_chain,omitempty"`
	LineageComplete bool    `json:"lineage_complete"`
	Pid             int32   `json:"pid"`
	Ppid            int32   `json:"ppid,omitempty"`
	Owner           string  `json:"owner,omitempty"`
	IP              string  `json:"ip"`
	Port            uint16  `json:"port"`
	ExitErrorno     string  `json:"exit_errorno"`
	DNSResolved     bool    `json:"dns_resolved"`
	// Bypass marks a connect() to an IP this run never resolved via DNS and that
	// is not this run's own sinkhole/infra -- i.e. a hardcoded destination that
	// skipped name resolution. Benign registry access always resolves first, so
	// a bypass is inherently non-registry. Surfaced onto the timeline so the
	// adjudicator can see a phone-home even when the sinkhole captured no body
	// (odd port, non-HTTP, or unfinished TLS).
	Bypass bool `json:"bypass"`
	// SelfBound marks a connect to a loopback port that a listening socket in this same
	// run had already been bound to -- the run talking to a server it started itself
	// (a package's test fetching its own sample server). It answers what the port number
	// could only guess at: a fixed port such as 8080 is still evidence when nothing in
	// the run listened on it (a malicious package dialing a fixed port).
	SelfBound bool `json:"self_bound"`
}

// localListener is a socket this run put into listen() on a loopback or wildcard
// address, i.e. a port that later loopback connects can be matched against.
type localListener struct {
	Time        string `json:"time"`
	Pid         int32  `json:"pid"`
	ContainerID string `json:"container_id,omitempty"`
	IP          string `json:"ip"`
	Port        uint16 `json:"port"`
}

type socketKey struct {
	pid int32
	fd  string
}

// listenerTracker follows bind and listen through the trace in file order. gVisor's
// Listen message carries the socket's address; when it does not (or reports port 0),
// the address the same process last bound that fd to is used instead. A bind to port 0
// alone names no port -- the kernel picks one at listen() -- so such a socket is only
// known if listen reports it.
type listenerTracker struct {
	bound     map[socketKey][]byte
	listeners []localListener
}

func newListenerTracker() *listenerTracker {
	return &listenerTracker{bound: map[socketKey][]byte{}}
}

// observe consumes bind and listen events and reports whether ev was one of them.
func (s *listenerTracker) observe(ev traceEvent) bool {
	key := socketKey{ev.Data.ContextData.ThreadGroupId, ev.Data.Fd.String()}
	switch ev.Type {
	case "syscall/bind":
		s.bound[key] = ev.Data.Address
		return true
	case "syscall/listen":
		ip, port, ok := parseSockaddr(ev.Data.Address)
		if !ok || port == 0 {
			ip, port, ok = parseSockaddr(s.bound[key])
		}
		if ok && port != 0 && isLocalBindAddress(ip) {
			s.listeners = append(s.listeners, localListener{
				Time: ev.Time, Pid: ev.Data.ContextData.ThreadGroupId,
				ContainerID: ev.Data.ContextData.ContainerId, IP: ip, Port: port,
			})
		}
		return true
	}
	return false
}

// isLocalBindAddress answers whether a listening socket on ip accepts loopback
// connects: loopback itself, or the wildcard address (0.0.0.0 / ::).
func isLocalBindAddress(ip string) bool {
	parsed := net.ParseIP(ip)
	return parsed != nil && (parsed.IsLoopback() || parsed.IsUnspecified())
}

// isSelfBound answers whether a loopback connect reaches a listener this run had
// already opened on that port, in the same container when both events name one.
func isSelfBound(target rawConnectTarget, containerID string, listeners []localListener) bool {
	parsed := net.ParseIP(target.IP)
	if parsed == nil || !parsed.IsLoopback() {
		return false
	}
	for _, l := range listeners {
		if l.Port != target.Port {
			continue
		}
		if containerID != "" && l.ContainerID != "" && containerID != l.ContainerID {
			continue
		}
		return true
	}
	return false
}

type networkSignals struct {
	DNSQueries               []dnsEvent           `json:"dns_queries"`
	SinkholedRequests        []sinkholedRequest   `json:"sinkholed_requests"`
	DomainEntropy            []domainEntropyEntry `json:"domain_entropy"`
	RawConnectTargets        []rawConnectTarget   `json:"raw_connect_targets"`
	IPHardcodeBypassAttempts []rawConnectTarget   `json:"ip_hardcode_bypass_attempts"`
	ConnectionFailures       []rawConnectTarget   `json:"connection_failures"`
	SNIRecords               []sniRecord          `json:"sni_records"`
	SNIMismatches            []sniMismatch        `json:"sni_mismatches"`
	LocalListeners           []localListener      `json:"local_listeners"`
	// Every destination above, joined by destination instead of by signal --
	// the "where did it try to send to" view the counted arrays cannot give.
	// See signals_network_iocs.go for what it does and does not claim.
	NetworkIOCs []networkIOC `json:"network_iocs"`
	// Connects the harness's own npm made to the registry front. They are the
	// install fetching the dependency tree, so they stay out of the arrays above
	// and are only counted here. registry-front.jsonl records what was fetched.
	RegistryFrontConnects int      `json:"registry_front_connects"`
	KnownGaps             []string `json:"known_gaps"`
}

// registryFrontPort is where collectors/registry-front.sh listens on the gateway.
const registryFrontPort = 8443

// isRegistryFrontConnect is the harness's registry install talking to the front.
// Only npm the harness started counts: an npm the package started is the
// package (attribution), and so is anything else that dials the front.
func isRegistryFrontConnect(info networkInfo, ip string, port uint16, owner string) bool {
	return info.GatewayIP != "" && ip == info.GatewayIP && port == registryFrontPort && owner == ownerInstaller
}

func parentChain(pid int32, parents map[int32]int32) ([]int32, bool) {
	if pid <= 0 {
		return nil, false
	}
	chain := []int32{pid}
	seen := map[int32]bool{pid: true}
	for len(chain) < 64 {
		parent, ok := parents[pid]
		if !ok || parent <= 0 || seen[parent] {
			return chain, false
		}
		chain = append(chain, parent)
		if parent == 1 {
			return chain, true
		}
		seen[parent] = true
		pid = parent
	}
	return chain, false
}

func buildNetworkSignals(raw rawLogs) networkSignals {
	commands := execveCommands(raw)
	attr := newAttributor(raw, commands)
	matcher := newRequestMatcher(raw)
	resolveStage := buildStageResolver(raw.Stages)
	// A connect's owner: the code hook.cjs saw open that socket, else the process.
	ownerOf := func(pid int32, ip string, port uint16, at string) string {
		if pid <= 0 {
			return ""
		}
		return attr.actorOwner(networkActor{Pid: pid}.withOrigin(connectOrigin(raw.NetAccess, pid, ip, port, at)))
	}
	sinkholed := make([]sinkholedRequest, 0, len(raw.Netsim))
	for _, n := range raw.Netsim {
		req := sinkholedRequest{Time: n.Time, Scheme: n.Scheme, SNI: n.SNI, Host: hostOf(n), Method: n.Method, Path: n.Path, BodyPreview: preview(n.Body, 500), BodySHA256: n.BodySHA256, Carries: matcher.requestCarries(n), BodyDecoded: decodedRequestBody(n), DownloadsExecutable: false, DownloadVerification: "sinkhole_non_executable_response"}
		req.ExfilPatternHits = exfilPatternHits(n)
		req.CanaryHits = canaryHits(n)
		req.networkActor, req.Owner = n.networkActor, attr.actorOwner(n.networkActor)
		req.Stage = resolveStage(n.Time)
		req.ParentChain, req.LineageComplete = parentChain(n.Pid, attr.parent)
		sinkholed = append(sinkholed, req)
	}
	queries := make([]dnsEvent, len(raw.DNS))
	for i, d := range raw.DNS {
		if d.Kind == "query" {
			d.Owner = attr.actorOwner(d.networkActor)
			d.Carries = matcher.dnsCarries(d.Domain)
		}
		queries[i] = d
	}

	domains := map[string]bool{}
	for _, d := range raw.DNS {
		if d.Kind == "query" {
			domains[d.Domain] = true
		}
	}
	for _, n := range raw.Netsim {
		if n.SNI != "" {
			domains[n.SNI] = true
		}
	}
	entropies := make([]domainEntropyEntry, 0, len(domains))
	for d := range domains {
		entropies = append(entropies, domainEntropyEntry{Domain: d, Entropy: round3(shannonEntropyString(d))})
	}
	sort.Slice(entropies, func(i, j int) bool { return entropies[i].Domain < entropies[j].Domain })

	dnsResolvedIPs := map[string]bool{}
	for _, d := range raw.DNS {
		if d.Kind == "reply" && ipv4Re.MatchString(d.Address) {
			dnsResolvedIPs[d.Address] = true
		}
	}

	infraIPs := buildInfraIPs(raw.NetworkInfo)
	var connectTargets, bypassAttempts, failures []rawConnectTarget
	registryFrontConnects := 0
	// One pass in file order, so a connect is only matched against listeners opened
	// before it.
	sockets := newListenerTracker()
	for _, ev := range raw.Trace {
		if sockets.observe(ev) {
			continue
		}
		if ev.Type != "syscall/connect" {
			continue
		}
		ip, port, ok := parseSockaddr(ev.Data.Address)
		if !ok {
			continue
		}
		pid := ev.Data.ContextData.ThreadGroupId
		if isRegistryFrontConnect(raw.NetworkInfo, ip, port, attr.ownerFromProcess(pid)) {
			registryFrontConnects++
			continue
		}
		target := rawConnectTarget{
			Time: ev.Time, Stage: resolveStage(ev.Time), Pid: pid, Ppid: attr.parent[pid], Owner: ownerOf(pid, ip, port, ev.Time), IP: ip, Port: port,
			ExitErrorno: errnoOf(ev.Data.Exit), DNSResolved: dnsResolvedIPs[ip],
		}
		target.Bypass = !target.DNSResolved && !isInfraIP(ip, infraIPs)
		target.SelfBound = isSelfBound(target, ev.Data.ContextData.ContainerId, sockets.listeners)
		target.ParentChain, target.LineageComplete = parentChain(pid, attr.parent)
		connectTargets = append(connectTargets, target)
		// Link-local and metadata addresses have no DNS name to look up, so
		// reaching one without a lookup is not a way around the resolver;
		// network_iocs reports them under their own classification. A private
		// address stays: a package sweeping the LAN (a sample sweeping
		// a private range on ports 22/445/80) connects exactly like this.
		if scope := addressScope(ip); !target.DNSResolved && !isInfraIP(ip, infraIPs) && scope != scopeLinkLocal && scope != scopeMetadata {
			bypassAttempts = append(bypassAttempts, target)
		}
		if target.ExitErrorno != "" && target.ExitErrorno != "0" {
			failures = append(failures, target)
		}
	}

	// network.pcap -> SNI-vs-actual-resolved-IP mismatch (a domain-fronting/C2
	// tell): plaintext ClientHello SNI is compared against dns.log answers
	// AND against this same capture's own DNS response packets (belt and
	// braces -- dnsmasq's own log line format has occasionally dropped a
	// reply under load in practice, but the packet is still on the wire).
	// See pcap_tls.go's header comment for why this is safe to hand-roll in
	// Go without a third-party dependency (PyPI/backend/app/pcap_tls.py
	// already does the identical thing in pure-stdlib Python).
	frames := loadPCAPFrames(raw.LogDir + "/network.pcap")
	sniRecords := extractSNIRecords(frames)
	dnsAnswers := extractDNSAnswers(frames)
	for domain, ips := range dnsAnswersFromLog(raw.DNS) {
		dnsAnswers[domain] = append(dnsAnswers[domain], ips...)
	}
	mismatches := sniMismatches(sniRecords, dnsAnswers)

	signals := networkSignals{
		DNSQueries:               orEmpty(queries),
		SinkholedRequests:        orEmpty(sinkholed),
		DomainEntropy:            orEmpty(entropies),
		RawConnectTargets:        orEmpty(connectTargets),
		IPHardcodeBypassAttempts: orEmpty(bypassAttempts),
		ConnectionFailures:       orEmpty(failures),
		SNIRecords:               orEmpty(sniRecords),
		SNIMismatches:            orEmpty(mismatches),
		LocalListeners:           orEmpty(sockets.listeners),
		RegistryFrontConnects:    registryFrontConnects,
		KnownGaps: []string{
			"self_bound needs session.json's syscall/bind and syscall/listen points; a run traced without them has no local_listeners and marks no connect self_bound, which means unobserved, not that the run started no server. Whether gVisor's Listen message reports the kernel-assigned port of a bind to port 0 is unconfirmed on a real run -- if it does not, such listeners are missed (no false self_bound, only a missing one).",
			"carries matches only captured plaintext and bounded URL/base64/gzip/JSON decodings against this run's known sandbox values; an encrypted or truncated value can remain unseen.",
			"downloads_executable remains false for npm sinkhole requests: the sinkhole returns a fixed JSON response, so a matching filename and later execution do not prove an executable was received.",
			"connection_failures is currently always empty: session.json (gVisor seccheck config) only subscribes to syscall/connect/enter, not /exit, so connect() never carries exit/errno info to check for failure -- confirmed against a real run (0 of 33 connect events had an 'exit' key). Fixing this means adding a connect/exit point to session.json, which this change deliberately does NOT do: it's untested whether gVisor's seccheck actually supports one, and a bad trace-point config could break the trace collector (and therefore every npm run) in a way this repo has no way to test without real gVisor infrastructure. Needs validation against a real gVisor build before it's safe to add.",
			"ip_hardcode_bypass_attempts compares connect()'s raw destination IP (the syscall argument itself, captured before the sandbox's DNAT sinkhole rewrites the packet) against IPs seen in dns.log replies -- a real hit means the package connected to an IP it never resolved via DNS, but a benign miss is also possible if the resolving happened before this run's DNS log started (e.g. a cached OS-level resolution), so treat this as a lead, not proof.",
			"sni_mismatches only sees plaintext ClientHello SNI (sent before TLS encryption begins) -- a client that skips SNI entirely (rare but valid) or a non-TLS protocol on port 443 isn't covered here.",
			"network_iocs is a join over the arrays above, not a new detector: it adds no destination none of them saw. A destination whose hostname never appeared in DNS, SNI or a Host header shows up as an ip row only, and a sinkholed request whose ClientHello was lost to the capture snaplen contributes its host but no port.",
			"network_iocs classification is structural, not reputational: 'external' means 'not this run's plumbing and not the npm registry', never 'known bad'. Nothing here consults any threat feed.",
		},
	}
	// Built from the finished signals rather than from raw.* again, so the IoC
	// view and the arrays it summarises can never disagree about what was seen.
	signals.NetworkIOCs = orEmpty(buildNetworkIOCs(raw, signals, infraIPs))
	return signals
}

// dnsAnswersFromLog folds dns.log's own parsed replies (loadDNSLog) into the
// same domain->IPs shape pcap-derived answers use, so sniMismatches checks
// against the union of both sources instead of only whichever one happened
// to capture a given reply.
func dnsAnswersFromLog(entries []dnsEvent) map[string][]string {
	out := map[string][]string{}
	for _, e := range entries {
		if e.Kind == "reply" && ipv4Re.MatchString(e.Address) {
			out[e.Domain] = append(out[e.Domain], e.Address)
		}
	}
	return out
}

func shannonEntropyString(s string) float64 {
	s = strings.ToLower(s)
	if s == "" {
		return 0
	}
	counts := map[rune]int{}
	for _, r := range s {
		counts[r]++
	}
	var entropy float64
	n := float64(len(s))
	for _, c := range counts {
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	return entropy
}
