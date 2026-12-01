package main

import (
	"math"
	"path"
)

// timeNearPair mirrors PyPI's signals.py _time_near: pairs each `sourceA/kindA`
// event with the nearest *later* `sourceB/kindB` event within windowS seconds.
// gvisor-sourced events carry ContextData.time_ns from the syscall point (the
// trace collector falls back to receipt time only for points without context),
// so they can participate in the same sub-second correlation as instrumentation
// events.
type timeNearPair struct {
	A          timelineEvent
	B          timelineEvent
	GapSeconds float64
}

const defaultCorrelationWindowS = 5.0

func timeNear(events []timelineEvent, sourceA, kindA, sourceB, kindB string, windowS float64) []timeNearPair {
	type withTime struct {
		event timelineEvent
		t     float64
		ok    bool
	}
	toEpoch := func(e timelineEvent) withTime {
		t, ok := parseTime(e.Time)
		if !ok {
			return withTime{e, 0, false}
		}
		return withTime{e, float64(t.UnixNano()) / 1e9, true}
	}

	var bEvents []withTime
	for _, e := range events {
		if e.Source == sourceB && e.Kind == kindB {
			bEvents = append(bEvents, toEpoch(e))
		}
	}

	var pairs []timeNearPair
	for _, e := range events {
		if e.Source != sourceA || e.Kind != kindA {
			continue
		}
		// A chain starts from the package acting. Every process descends from
		// PID 1, so a harness or installer source event would pass the lineage
		// check for any request at all. See attribution.go.
		if e.Owner != ownerPackage {
			continue
		}
		a := toEpoch(e)
		if !a.ok {
			continue
		}
		var best *withTime
		var bestGap float64
		for i := range bEvents {
			b := bEvents[i]
			// netsim stamps whole seconds, truncated, so a request can read
			// up to a second before the exec that sent it (see
			// netsimClockToleranceS). Without this allowance a chain formed or
			// not depending on where the second boundary fell -- the same
			// sample verified on one run and produced no chain on the next.
			tolerance := 0.0
			if sourceB == "network" && kindB == "sinkholed_request" {
				tolerance = netsimClockToleranceS
			}
			if !b.ok || b.t < a.t-tolerance {
				continue
			}
			gap := math.Max(b.t-a.t, 0)
			if gap <= windowS && (best == nil || gap < bestGap) {
				best = &bEvents[i]
				bestGap = gap
			}
		}
		if best != nil {
			pairs = append(pairs, timeNearPair{A: a.event, B: best.event, GapSeconds: round3(bestGap)})
		}
	}
	return pairs
}

type correlationChain struct {
	Title      string          `json:"title"`
	Confidence float64         `json:"confidence"`
	GapSeconds float64         `json:"gap_seconds"`
	Events     []timelineEvent `json:"events"`

	// Verified says both ends of the chain were checked to be one actor's work
	// in the right order, not merely close in time: the earlier event happened
	// first (timeNear already guarantees that), the process behind the network
	// request was identified from the raw connect() syscall, and that process
	// is the earlier event's own process or a descendant of it. Only a
	// verified chain may raise a rollup severity; an unverified one stays
	// evidence, and UnverifiedReason names the check it failed.
	Verified         bool     `json:"verified"`
	VerifiedBy       []string `json:"verified_by,omitempty"`
	UnverifiedReason string   `json:"unverified_reason,omitempty"`
	ActorPid         int32    `json:"actor_pid,omitempty"`
	NetworkActorPid  int32    `json:"network_actor_pid,omitempty"`
}

type correlationsResult struct {
	Chains []correlationChain `json:"chains"`
	// KnownGaps records what this verification can and cannot see, so nobody
	// reads `verified: false` as "benign".
	KnownGaps []string `json:"known_gaps"`
}

const behaviorFlowLimit = 20

// behaviorFlowResult is the small, stable view of correlations that travels
// downstream in summary.json. The full correlation document remains available
// as correlations.json; this view contains only what a dashboard needs to draw
// the observed sequence without inventing a verdict.
type behaviorFlowResult struct {
	Source        string              `json:"source"`
	Chains        []behaviorFlowChain `json:"chains"`
	OmittedChains int                 `json:"omitted_chains,omitempty"`
	KnownGaps     []string            `json:"known_gaps,omitempty"`
}

type behaviorFlowChain struct {
	Title              string             `json:"title"`
	Verified           bool               `json:"verified"`
	Confidence         float64            `json:"confidence"`
	GapSeconds         float64            `json:"gap_seconds"`
	VerifiedBy         []string           `json:"verified_by,omitempty"`
	VerificationReason string             `json:"verification_reason,omitempty"`
	Steps              []behaviorFlowStep `json:"steps"`
}

type behaviorFlowStep struct {
	Stage               string              `json:"stage,omitempty"`
	Time                string              `json:"time,omitempty"`
	Source              string              `json:"source"`
	Action              string              `json:"action"`
	Owner               string              `json:"owner,omitempty"`
	Pid                 int32               `json:"pid,omitempty"`
	Target              *behaviorFlowTarget `json:"target,omitempty"`
	Carries             []string            `json:"carries,omitempty"`
	DownloadsExecutable bool                `json:"downloads_executable,omitempty"`
}

type behaviorFlowTarget struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

func behaviorFlowStepFromEvent(event timelineEvent) behaviorFlowStep {
	step := behaviorFlowStep{
		Stage: event.Stage, Time: event.Time, Source: event.Source,
		Action: event.Kind, Owner: event.Owner,
	}
	switch detail := event.Detail.(type) {
	case hookEvent:
		step.Pid = int32(detail.Pid)
		switch {
		case detail.CallerFile != "":
			step.Target = &behaviorFlowTarget{Kind: "path", Value: detail.CallerFile}
		case detail.Specifier != "":
			step.Target = &behaviorFlowTarget{Kind: "module", Value: detail.Specifier}
		case detail.Key != "":
			step.Target = &behaviorFlowTarget{Kind: "name", Value: detail.Key}
		case event.Source == "env" && event.Kind == "enumerate":
			step.Target = &behaviorFlowTarget{Kind: "name", Value: "environment"}
		}
	case execCommand:
		step.Pid = detail.Pid
		if detail.Pathname != "" {
			step.Target = &behaviorFlowTarget{Kind: "exe", Value: detail.Pathname}
		}
	case sinkholedRequestEvent:
		step.Pid = detail.Pid
		step.Carries = detail.Carries
		step.DownloadsExecutable = detail.DownloadsExecutable
		if host := requestHost(event); host != "" {
			step.Target = &behaviorFlowTarget{Kind: "domain", Value: host}
		} else if detail.Path != "" {
			step.Target = &behaviorFlowTarget{Kind: "url", Value: detail.Path}
		}
	}
	return step
}

func buildBehaviorFlow(correlations correlationsResult) behaviorFlowResult {
	limit := min(len(correlations.Chains), behaviorFlowLimit)
	chains := make([]behaviorFlowChain, 0, limit)
	for _, chain := range correlations.Chains[:limit] {
		steps := make([]behaviorFlowStep, 0, len(chain.Events))
		for _, event := range chain.Events {
			steps = append(steps, behaviorFlowStepFromEvent(event))
		}
		chains = append(chains, behaviorFlowChain{
			Title: chain.Title, Verified: chain.Verified, Confidence: chain.Confidence,
			GapSeconds: chain.GapSeconds, VerifiedBy: chain.VerifiedBy,
			VerificationReason: chain.UnverifiedReason, Steps: steps,
		})
	}
	return behaviorFlowResult{
		Source: "correlations", Chains: chains,
		OmittedChains: len(correlations.Chains) - limit,
		KnownGaps:     correlations.KnownGaps,
	}
}

// chainVerifier attributes a sinkholed request back to the process that made
// it, and answers whether two pids are the same actor or one another's
// descendant.
//
// The sinkhole sidecar (sandbox/netsim) sees the request but not its sender:
// netsim.json carries no pid. The raw connect() syscall does (see
// signals_network.go's rawConnectTargets), so a request is attributed to the
// nearest connect() at or before its own timestamp inside the correlation
// window. That is the only actor link this sandbox actually observes.
type chainVerifier struct {
	connects []rawConnectTarget
	// npm's own traffic: DNS lookups and connects to the registry's
	// addresses. A sinkholed request is never one of these, and letting them
	// win "nearest connect" pinned the package's request on npm itself.
	npmOwn map[string]bool
	parent map[int32]int32
	window float64
}

func newChainVerifier(n networkSignals, p processSignals, window float64) chainVerifier {
	parent := make(map[int32]int32, len(p.Commands))
	for _, c := range p.Commands {
		parent[c.Pid] = c.Ppid
	}
	for _, connect := range n.RawConnectTargets {
		for i := 0; i+1 < len(connect.ParentChain); i++ {
			if _, known := parent[connect.ParentChain[i]]; !known {
				parent[connect.ParentChain[i]] = connect.ParentChain[i+1]
			}
		}
	}
	connects := append([]rawConnectTarget(nil), n.RawConnectTargets...)
	npmOwn := map[string]bool{}
	for _, ioc := range n.NetworkIOCs {
		if ioc.Type == "ip" && ioc.Classification == "registry" {
			npmOwn[ioc.Value] = true
		}
	}
	return chainVerifier{connects: connects, npmOwn: npmOwn, parent: parent, window: window}
}

// netsimClockToleranceS absorbs the sinkhole's own timestamp resolution.
// netsim.json records whole seconds (RFC 3339 stamps without fractions)
// while a connect() syscall carries nanoseconds, so truncation can place the
// request up to a second *before* the connect that caused it. Attribution
// therefore accepts a connect slightly after the request as well.
const netsimClockToleranceS = 1.5

// requestActor returns the pid of the connect() that best explains a network
// event at time `at`.
func (v chainVerifier) requestActor(at string) (int32, bool) {
	return v.requestActorWhere(at, nil)
}

// requestActorWhere is requestActor restricted to connects whose destination
// passes keep. Two requests close together would otherwise both resolve to the
// same nearest connect, and a chain between them would verify itself.
func (v chainVerifier) requestActorWhere(at string, keep func(rawConnectTarget) bool) (int32, bool) {
	target, ok := parseTime(at)
	if !ok {
		return 0, false
	}
	var pid int32
	var found bool
	var bestGap float64
	for _, c := range v.connects {
		if c.Port == 53 || v.npmOwn[c.IP] {
			continue
		}
		if keep != nil && !keep(c) {
			continue
		}
		ct, ok := parseTime(c.Time)
		if !ok {
			continue
		}
		gap := target.Sub(ct).Seconds()
		if gap > v.window || gap < -netsimClockToleranceS {
			continue
		}
		if abs := math.Abs(gap); !found || abs < bestGap {
			pid, found, bestGap = c.Pid, true, abs
		}
	}
	return pid, found
}

// sameActorLineage is true if `descendant` is `ancestor` itself or was spawned
// (transitively) by it. Walks at most 64 links so a cyclic or degenerate ppid
// map from a partial trace cannot hang the extractor.
func (v chainVerifier) sameActorLineage(ancestor, descendant int32) bool {
	if ancestor == 0 || descendant == 0 {
		return false
	}
	pid := descendant
	for i := 0; i < 64; i++ {
		if pid == ancestor {
			return true
		}
		next, ok := v.parent[pid]
		if !ok || next == pid {
			return false
		}
		pid = next
	}
	return false
}

// eventActorPid pulls the acting pid out of an event's own detail. Only
// process/env/code events carry one; a network event never does (see
// chainVerifier).
func eventActorPid(e timelineEvent) (int32, bool) {
	switch d := e.Detail.(type) {
	case execCommand:
		return d.Pid, d.Pid != 0
	case hookEvent:
		return int32(d.Pid), d.Pid != 0
	}
	return 0, false
}

// verify fills in the verification fields of one "source event -> network
// event" chain.
func (v chainVerifier) verify(chain correlationChain, source, network timelineEvent) correlationChain {
	if source.Owner != ownerPackage || network.Owner != ownerPackage {
		chain.UnverifiedReason = "non_package_or_unknown_owner"
		return chain
	}
	actor, haveActor := eventActorPid(source)
	chain.ActorPid = actor
	if !haveActor {
		chain.UnverifiedReason = "source_actor_unknown"
		return chain
	}
	netActor, haveNetActor := v.requestActor(network.Time)
	chain.NetworkActorPid = netActor
	if !haveNetActor {
		chain.UnverifiedReason = "network_actor_unattributed"
		return chain
	}
	if !v.sameActorLineage(actor, netActor) {
		chain.UnverifiedReason = "actor_unrelated"
		return chain
	}
	chain.Verified = true
	chain.VerifiedBy = []string{"time_order", "actor_lineage"}
	return chain
}

// buildCorrelations looks for cross-category causal chains -- the same
// category of signal build_correlations (PyPI's signals.py) produces, adapted
// to what's actually observable here (see README's "Known limitations": no
// file.read/file.chmod trace points under gVisor seccheck, so those two PyPI
// chains have no npm equivalent).
//
// A chain is evidence by itself. Only a chain whose time order *and* acting
// process were both checked (Verified) may raise a rollup severity -- an
// unverified time coincidence never promotes.
func buildCorrelations(events []timelineEvent, n networkSignals, p processSignals) correlationsResult {
	verifier := newChainVerifier(n, p, defaultCorrelationWindowS)
	var chains []correlationChain

	for _, pair := range timeNear(events, "env", "enumerate", "network", "sinkholed_request", defaultCorrelationWindowS) {
		chains = append(chains, verifier.verify(correlationChain{
			Title: "environment enumeration followed by network activity", Confidence: 0.7,
			GapSeconds: pair.GapSeconds, Events: []timelineEvent{pair.A, pair.B},
		}, pair.A, pair.B))
	}
	for _, pair := range timeNear(events, "code", "base64_decode", "network", "sinkholed_request", defaultCorrelationWindowS) {
		chains = append(chains, verifier.verify(correlationChain{
			Title: "base64 decode followed by network activity", Confidence: 0.65,
			GapSeconds: pair.GapSeconds, Events: []timelineEvent{pair.A, pair.B},
		}, pair.A, pair.B))
	}
	for _, pair := range timeNear(events, "process", "execve", "network", "sinkholed_request", defaultCorrelationWindowS) {
		if c, ok := pair.A.Detail.(execCommand); ok {
			if !shellBasenames[path.Base(c.Pathname)] && !shellBasenames[path.Base(argvBase(c))] {
				continue
			}
		}
		chains = append(chains, verifier.verify(correlationChain{
			Title: "shell execution followed by network activity", Confidence: 0.6,
			GapSeconds: pair.GapSeconds, Events: []timelineEvent{pair.A, pair.B},
		}, pair.A, pair.B))
	}

	chains = append(chains, metadataThenPublicChains(events, verifier)...)

	return correlationsResult{
		Chains: orEmpty(chains),
		KnownGaps: []string{
			"netsim.json carries no pid, so a sinkholed request is attributed to the nearest connect() syscall at or before it inside the correlation window. A run whose gVisor trace lost its connect events leaves every chain unverified (unverified_reason=network_actor_unattributed) -- that is a missing observation, not evidence of benign behavior.",
			"actor lineage comes from execve's own contextData parentage, so a process that never called execve is absent from the ppid map and its chains stay unverified (unverified_reason=actor_unrelated).",
		},
	}
}

func argvBase(c execCommand) string {
	if len(c.Argv) == 0 {
		return ""
	}
	return c.Argv[0]
}

func verifiedChainCount(chains []correlationChain) int {
	n := 0
	for _, c := range chains {
		if c.Verified {
			n++
		}
	}
	return n
}

func requestHost(e timelineEvent) string {
	switch d := e.Detail.(type) {
	case sinkholedRequestEvent:
		return hostOf(d.netsimEvent)
	case netsimEvent:
		return hostOf(d)
	}
	return ""
}

// metadataThenPublicChains pairs a request to a cloud metadata endpoint with
// the next request to a public host inside the window. Reading the metadata
// service alone is how SDKs find their region; handing what it returned to a
// third party is the instance-credential theft shape. Both ends are network
// events with no pid of their own, so each is attributed to its connect() and
// the chain is verified only when the two connects share a lineage.
func metadataThenPublicChains(events []timelineEvent, v chainVerifier) []correlationChain {
	var chains []correlationChain
	for i, a := range events {
		if a.Source != "network" || a.Kind != "sinkholed_request" || addressScope(requestHost(a)) != scopeMetadata {
			continue
		}
		at, ok := parseTime(a.Time)
		if !ok {
			continue
		}
		for _, b := range events[i+1:] {
			if b.Source != "network" || b.Kind != "sinkholed_request" {
				continue
			}
			host := requestHost(b)
			if addressScope(host) != scopePublic || registryHosts[host] {
				continue
			}
			bt, ok := parseTime(b.Time)
			if !ok {
				continue
			}
			gap := bt.Sub(at).Seconds()
			if gap < 0 {
				continue
			}
			if gap > defaultCorrelationWindowS {
				break
			}
			chain := correlationChain{
				Title: "cloud metadata lookup followed by an outbound request", Confidence: 0.7,
				GapSeconds: round3(gap), Events: []timelineEvent{a, b},
			}
			toMetadata := func(c rawConnectTarget) bool { return addressScope(c.IP) == scopeMetadata }
			elsewhere := func(c rawConnectTarget) bool { return !toMetadata(c) }
			actorA, okA := v.requestActorWhere(a.Time, toMetadata)
			actorB, okB := v.requestActorWhere(b.Time, elsewhere)
			chain.ActorPid, chain.NetworkActorPid = actorA, actorB
			switch {
			case a.Owner != ownerPackage || b.Owner != ownerPackage:
				chain.UnverifiedReason = "non_package_or_unknown_owner"
			case !okA:
				chain.UnverifiedReason = "source_actor_unknown"
			case !okB:
				chain.UnverifiedReason = "network_actor_unattributed"
			case !v.sameActorLineage(actorA, actorB) && !v.sameActorLineage(actorB, actorA):
				chain.UnverifiedReason = "actor_unrelated"
			default:
				chain.Verified = true
				chain.VerifiedBy = []string{"time_order", "actor_lineage"}
			}
			chains = append(chains, chain)
			break
		}
	}
	return chains
}
