package main

import "sort"

type pidSample struct {
	Time string `json:"time"`
	PIDs int    `json:"pids"`
}

type timingSignals struct {
	PIDCountTimeseries       []pidSample `json:"pid_count_timeseries"`
	PIDCountAtEnd            float64     `json:"pid_count_at_end"`
	PIDCountMedianDuringBody float64     `json:"pid_count_median_during_body"`
	// BodySampleCount is how many samples pid_count_median_during_body was
	// computed from -- a fast install (docker stats --no-stream itself has
	// real latency, so ~2s/sample in practice, not the 0.5s poll interval)
	// can leave this at 0, which makes the at-end/during-body comparison
	// meaningless. Check this before trusting that comparison.
	BodySampleCount int      `json:"body_sample_count"`
	ExitCode        string   `json:"exit_code"`
	KnownGaps       []string `json:"known_gaps"`
}

func buildTimingSignals(raw rawLogs) timingSignals {
	samples := make([]pidSample, 0, len(raw.Resource))
	for _, r := range raw.Resource {
		if r.Stats.PIDs == "" {
			continue
		}
		samples = append(samples, pidSample{Time: r.Time, PIDs: atoiOr(r.Stats.PIDs, 0)})
	}

	var atEnd, medianDuringBody float64
	var bodyCount int
	if n := len(samples); n > 0 {
		tailN := 5
		if tailN > n {
			tailN = n
		}
		var sum int
		for _, s := range samples[n-tailN:] {
			sum += s.PIDs
		}
		atEnd = float64(sum) / float64(tailN)

		body := samples[:n-tailN]
		bodyCount = len(body)
		medianDuringBody = medianPIDs(body)
	}

	return timingSignals{
		PIDCountTimeseries:       orEmpty(samples),
		PIDCountAtEnd:            round3(atEnd),
		PIDCountMedianDuringBody: round3(medianDuringBody),
		BodySampleCount:          bodyCount,
		ExitCode:                 raw.ExitCode,
		KnownGaps: []string{
			"resource.json now polls through entrypoint.sh's post-install linger (collectors/resource-metrics.sh is stopped in run.sh's cleanup() trap, not right after install), so pid_count_at_end reflects genuine post-install state -- but there's no exact 'install finished' timestamp recorded, so the split between 'during install' and 'at end' is an approximation (last 5 samples vs. the rest), not an exact boundary.",
			"a baseline PID count of ~2 (entrypoint.sh's own lingering shell + its sleep) is normal and NOT evidence of a leftover malicious process by itself -- compare pid_count_at_end against pid_count_median_during_body, not against zero.",
			"a fast install can leave body_sample_count at 0 (docker stats --no-stream has real per-call latency, ~1-2s observed, not the nominal 0.5s poll interval) -- with no during-install baseline, pid_count_at_end isn't comparable to anything and shouldn't be treated as a residual-process signal.",
		},
	}
}

func medianPIDs(samples []pidSample) float64 {
	if len(samples) == 0 {
		return 0
	}
	vals := make([]int, len(samples))
	for i, s := range samples {
		vals[i] = s.PIDs
	}
	sort.Ints(vals)
	mid := len(vals) / 2
	if len(vals)%2 == 0 {
		return float64(vals[mid-1]+vals[mid]) / 2
	}
	return float64(vals[mid])
}
