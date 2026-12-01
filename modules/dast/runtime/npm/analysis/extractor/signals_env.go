package main

import "sort"

type envCorrelationHit struct {
	EnumerationTime string  `json:"enumeration_time"`
	NetworkTime     string  `json:"network_time"`
	NetworkKind     string  `json:"network_kind"` // "dns_query" or "sinkholed_request"
	NetworkTarget   string  `json:"network_target"`
	DeltaSeconds    float64 `json:"delta_seconds"`
}

type envSignals struct {
	FullEnumerationEvents          []hookEvent               `json:"full_enumeration_events"`
	KeyAccessCounts                map[string]int            `json:"key_access_counts"`
	EnumerationNearNetworkActivity []envCorrelationHit       `json:"enumeration_near_network_activity"`
	HarnessEventsExcluded          int                       `json:"harness_events_excluded"`
	OtherOwnerEvents               map[string]map[string]int `json:"other_owner_events"`
	KnownGaps                      []string                  `json:"known_gaps"`
}

// How long after a full process.env enumeration a network send still counts
// as "related" -- arbitrary but generous; this is a lead for a human/future
// rule engine to look at, not a verdict.
const envNetworkCorrelationWindow = 5.0 // seconds

func buildEnvSignals(raw rawLogs, _ []timelineEvent) envSignals {
	var enumerations []hookEvent
	keyCounts := map[string]int{}
	harnessExcluded := 0
	otherOwners := map[string]map[string]int{}
	attr := newAttributor(raw, execveCommands(raw))
	for _, e := range attr.attributeHooks(raw.EnvAccess) {
		// The probe reads the environment to do its own job. Attributing that
		// to the package is what made env signals fire on every run. Node
		// enumerating process.env to build a child's environment, with no
		// package frame on the stack, is the same kind of event.
		if e.Owner != ownerPackage {
			if otherOwners[e.Owner] == nil {
				otherOwners[e.Owner] = map[string]int{}
			}
			otherOwners[e.Owner][e.Type]++
			if isNonPackageOwner(e.Owner) {
				harnessExcluded++
			}
			continue
		}
		switch e.Type {
		case "enumerate":
			enumerations = append(enumerations, e)
		case "get":
			keyCounts[e.Key]++
		}
	}

	type networkPoint struct {
		time   string
		kind   string
		target string
	}
	var networkPoints []networkPoint
	for _, d := range raw.DNS {
		if d.Kind == "query" {
			networkPoints = append(networkPoints, networkPoint{d.Time, "dns_query", d.Domain})
		}
	}
	for _, n := range raw.Netsim {
		target := n.SNI
		if target == "" {
			target = n.Path
		}
		networkPoints = append(networkPoints, networkPoint{n.Time, "sinkholed_request", target})
	}

	var hits []envCorrelationHit
	for _, enu := range enumerations {
		enuT, ok := parseTime(enu.Time)
		if !ok {
			continue
		}
		for _, np := range networkPoints {
			npT, ok := parseTime(np.time)
			if !ok {
				continue
			}
			delta := npT.Sub(enuT).Seconds()
			if delta >= 0 && delta <= envNetworkCorrelationWindow {
				hits = append(hits, envCorrelationHit{
					EnumerationTime: enu.Time, NetworkTime: np.time, NetworkKind: np.kind,
					NetworkTarget: np.target, DeltaSeconds: round3(delta),
				})
			}
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].EnumerationTime < hits[j].EnumerationTime })

	return envSignals{
		FullEnumerationEvents:          orEmpty(enumerations),
		KeyAccessCounts:                keyCounts,
		EnumerationNearNetworkActivity: orEmpty(hits),
		HarnessEventsExcluded:          harnessExcluded,
		OtherOwnerEvents:               otherOwners,
		KnownGaps: []string{
			"only observable for Node processes -- see sandbox/instrument/hook.cjs. A non-Node lifecycle script (raw shell, a native binary) reading environment variables directly (e.g. via getenv(3)) leaves no trace here.",
			"enumeration_near_network_activity is a timing coincidence within a fixed window, not a proven data flow -- a package that happens to enumerate env vars for an unrelated reason and then makes any network call shortly after will also show up here.",
		},
	}
}
