package main

import (
	"bufio"
	"encoding/json"
	"os"
	"sort"
)

// timelineEvent is the common shape every raw source gets flattened into for
// events.jsonl -- the backbone the per-category *_signals.json files and
// summary.json are all views over.
type timelineEvent struct {
	Stage string `json:"stage"`
	// Who did it and what made it run -- see attribution.go. A consumer
	// deciding on package behavior must not count an event whose owner is
	// runtime, installer or harness.
	Owner   string `json:"owner"`
	Trigger string `json:"trigger"`
	Time    string `json:"time"`
	Source  string `json:"source"` // process | filesystem | dns | network | env | code
	Kind    string `json:"kind"`
	Detail  any    `json:"detail"`
}

// sinkholedRequestEvent is one netsim.json record plus the sensitive-data
// pattern names its body/path matched (see exfilPatternHits).
type sinkholedRequestEvent struct {
	netsimEvent
	ExfilPatternHits     []string    `json:"exfil_pattern_hits,omitempty"`
	CanaryHits           []canaryHit `json:"canary_hits,omitempty"`
	Carries              []string    `json:"carries"`
	BodyDecoded          any         `json:"body_decoded,omitempty"`
	DownloadsExecutable  bool        `json:"downloads_executable"`
	DownloadVerification string      `json:"download_verification"`
	ParentChain          []int32     `json:"parent_chain,omitempty"`
	LineageComplete      bool        `json:"lineage_complete"`
}

func buildEvents(raw rawLogs) []timelineEvent {
	var events []timelineEvent
	commands := execveCommands(raw)
	attr := newAttributor(raw, commands)
	matcher := newRequestMatcher(raw)

	for _, c := range attr.attributeCommands(commands) {
		events = append(events, timelineEvent{Time: c.Time, Owner: c.Owner, Trigger: c.Trigger, Source: "process", Kind: "execve", Detail: c})
	}
	for _, d := range raw.DNS {
		if d.Kind == "query" {
			d.Carries = matcher.dnsCarries(d.Domain)
		}
		// A query carries the process that sent it when its packet could be
		// traced (network_actors.go); a reply is the resolver's, and stays unknown.
		events = append(events, timelineEvent{Time: d.Time, Owner: attr.actorOwner(d.networkActor), Trigger: attr.triggerFor(d.Pid, d.Time), Source: "dns", Kind: d.Kind, Detail: d})
	}
	for _, n := range raw.Netsim {
		chain, complete := parentChain(n.Pid, attr.parent)
		// The sinkholed request alone is an observation, not an attack finding:
		// the sandbox catches every outbound request, benign or not. What
		// separates "a request happened" from "review this" is whether the
		// body/path matched a sensitive-data pattern, so the timeline carries
		// those hits with the event instead of leaving them only in
		// network_signals.json where a per-event consumer can't see them.
		// Owner/trigger come from the process the request's TCP connection
		// traces back to (network_actors.go); a request that cannot be traced
		// that way is matched to the nearest connect() later: see
		// attributeRequests.
		events = append(events, timelineEvent{
			Time: n.Time, Owner: attr.actorOwner(n.networkActor), Trigger: attr.triggerFor(n.Pid, n.Time), Source: "network", Kind: "sinkholed_request",
			Detail: sinkholedRequestEvent{netsimEvent: n, ExfilPatternHits: exfilPatternHits(n), CanaryHits: canaryHits(n), Carries: matcher.requestCarries(n), BodyDecoded: decodedRequestBody(n), DownloadsExecutable: false, DownloadVerification: "sinkhole_non_executable_response", ParentChain: chain, LineageComplete: complete},
		})
	}
	for _, e := range attr.attributeHooks(raw.EnvAccess) {
		events = append(events, timelineEvent{Time: e.Time, Owner: e.Owner, Trigger: e.Trigger, Source: "env", Kind: e.Type, Detail: e})
	}
	for _, e := range attr.attributeHooks(raw.CodeExec) {
		events = append(events, timelineEvent{Time: e.Time, Owner: e.Owner, Trigger: e.Trigger, Source: "code", Kind: e.Type, Detail: e})
	}
	// Traversal candidates require-probe.js actually invoked after loading the
	// modules (see sandbox/instrument/require-probe.js's runCandidates) --
	// distinct from a plain require()/import(), since real payloads are
	// commonly gated behind an init()/setup()-style call. Only calls that
	// completed are timeline events; a call that threw or rejected before doing
	// anything observable isn't itself a behavior worth an event (still
	// visible in require-probe.json/summary.json's counts either way).
	//
	// Time is the call's *start*. Anything the call did lands between it and
	// the next candidate's start, which is what makes the hook logs
	// attributable to a specific call at all.
	for _, fc := range raw.RequireProbe.CalledFunctions {
		if fc.Outcome == "returned" {
			// The call itself is the probe's action; what it caused carries
			// its own owner on its own events.
			events = append(events, timelineEvent{Time: fc.Time, Owner: ownerHarness, Trigger: triggerFunctionCall, Source: "code", Kind: "function_call", Detail: fc})
		}
	}

	for _, e := range raw.Supplemental {
		owner := attr.ownerFromProcess(e.Pid)
		if ours(e) {
			owner = ownerHarness
		}
		events = append(events, timelineEvent{Time: e.Time, Owner: owner, Trigger: attr.triggerFor(e.Pid, e.Time), Source: "gvisor_strace", Kind: e.Kind, Detail: e})
	}
	// Processes that acted without ever running a program of their own: their
	// parent, so their connects, lookups and reads can be followed back.
	for _, f := range forkEvents(buildLineage(raw, commands), commands, networkActorPids(raw)) {
		events = append(events, timelineEvent{Time: f.Time, Owner: attr.ownerFromProcess(f.Pid), Trigger: attr.triggerFor(f.Pid, f.Time), Source: "process", Kind: "fork", Detail: f})
	}
	resolve := buildStageResolver(raw.Stages)
	for i := range events {
		events[i].Stage = resolve(events[i].Time)
	}
	sortEventsByTime(events)
	return events
}

func sortEventsByTime(events []timelineEvent) {
	sort.SliceStable(events, func(i, j int) bool {
		ti, iok := parseTime(events[i].Time)
		tj, jok := parseTime(events[j].Time)
		if !iok || !jok {
			return events[i].Time < events[j].Time // best-effort lexical fallback
		}
		return ti.Before(tj)
	})
}

// withConnectEvents returns a copy of events with one timeline entry per
// observed connect() destination appended, then re-sorted. These live only in
// network_signals.json otherwise, so the adapter -- which reads events.jsonl --
// never saw them, and a payload that spawned a process and dialled out on an
// odd port (past the 80/443 sinkhole) reached the adjudicator with no
// destination at all. Kept out of buildEvents so the process/env/correlation
// views, which are computed from the base timeline, are unchanged.
func withConnectEvents(events []timelineEvent, n networkSignals) []timelineEvent {
	out := make([]timelineEvent, len(events), len(events)+len(n.RawConnectTargets))
	copy(out, events)
	for _, t := range n.RawConnectTargets {
		kind := "connect_attempt"
		if t.Bypass {
			kind = "connect_bypass"
		}
		out = append(out, timelineEvent{Time: t.Time, Owner: t.Owner, Source: "network", Kind: kind, Detail: t})
	}
	sortEventsByTime(out)
	return out
}

// Keep the full timeline through correlation and attribution, then omit only
// ordinary dependency requires from the published event file. The raw hook
// log and code signal calculation still retain them for loaded-module counts.
func compactOrdinaryDependencyRequires(events []timelineEvent) ([]timelineEvent, int) {
	kept := make([]timelineEvent, 0, min(len(events), 8192))
	aggregated := 0
	for _, event := range events {
		if event.Source == "code" && event.Kind == "require" && event.Owner == ownerDependency {
			if detail, ok := event.Detail.(hookEvent); ok && !retainRequireEvidence(detail.Specifier) {
				aggregated++
				continue
			}
		}
		kept = append(kept, event)
	}
	return kept, aggregated
}

func eventTimeBounds(events []timelineEvent) (string, string) {
	var first, last string
	var firstTime, lastTime int64
	for _, event := range events {
		parsed, ok := parseTime(event.Time)
		if !ok {
			continue
		}
		ns := parsed.UnixNano()
		if first == "" || ns < firstTime {
			first, firstTime = event.Time, ns
		}
		if last == "" || ns > lastTime {
			last, lastTime = event.Time, ns
		}
	}
	return first, last
}

func writeEventsJSONL(path string, events []timelineEvent) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	defer w.Flush()
	enc := json.NewEncoder(w)
	for _, e := range events {
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	return nil
}
