package main

import (
	"encoding/json"
	"strconv"
	"time"
)

func unmarshalLenient(raw json.RawMessage, v any) bool {
	return json.Unmarshal(raw, v) == nil
}

// errnoOf safely reads an errno off a possibly-nil *traceExit -- session.json
// only subscribes most syscalls at /enter (only execve also gets /exit), so
// e.g. connect events never carry exit info at all and this is always "".
func errnoOf(e *traceExit) string {
	if e == nil {
		return ""
	}
	return e.Errorno
}

func preview(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "...(truncated)"
}

func round3(f float64) float64 {
	return float64(int(f*1000+0.5)) / 1000
}

func atoiOr(s string, def int) int {
	v, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return v
}

// parseTime is tolerant of every timestamp format this project's collectors
// produce: Go's time.Now().UTC().Format(time.RFC3339Nano) (gvisor-trace.json,
// hook.cjs's new Date().toISOString() is the same format), netsim.py's
// second-precision "...Z" (no fractional seconds), and `docker logs -t`'s
// own RFC3339Nano prefix (dns.log).
func parseTime(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, true
	}
	return time.Time{}, false
}
