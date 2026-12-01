package main

import (
	"sort"
	"strconv"
	"time"
)

// Labels describe execution time, not process ancestry. Keep all recorded
// pipeline steps, including collection, so late package activity is not lost.
func buildStageResolver(stages []stageAttempt) func(string) string {
	type mark struct {
		start time.Time
		name  string
	}
	var marks []mark
	var finish time.Time
	for _, s := range stages {
		start, ok := parseTime(s.StartedAt)
		if !ok || s.Name == "" {
			continue
		}
		marks = append(marks, mark{start, s.Name})
		if end, ok := parseTime(s.EndedAt); ok && end.After(finish) {
			finish = end
		}
	}
	sort.SliceStable(marks, func(i, j int) bool { return marks[i].start.Before(marks[j].start) })
	return func(value string) string {
		ts, ok := parseTime(value)
		if !ok || len(marks) == 0 {
			return "unknown"
		}
		if ts.Before(marks[0].start) {
			return "pre_stages"
		}
		if !finish.IsZero() && ts.After(finish) {
			return "post_stages"
		}
		i := sort.Search(len(marks), func(i int) bool { return marks[i].start.After(ts) })
		return marks[i-1].name
	}
}

func traceOccurrenceTime(ev traceEvent) string {
	if ns, err := strconv.ParseInt(ev.Data.ContextData.TimeNs, 10, 64); err == nil && ns > 0 {
		return time.Unix(0, ns).UTC().Format(time.RFC3339Nano)
	}
	return ev.Time // Older traces lack context time; retain their receipt timestamp.
}

// Add labels to timestamped evidence in every signal document, including nested
// copies. Untimed aggregates and raw artifacts retain their original schema.
func labelSignalTimes(value any, resolve func(string) string) {
	switch v := value.(type) {
	case map[string]any:
		if ts, ok := v["time"].(string); ok {
			v["stage"] = resolve(ts)
		}
		for _, child := range v {
			labelSignalTimes(child, resolve)
		}
	case []any:
		for _, child := range v {
			labelSignalTimes(child, resolve)
		}
	}
}
