package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// A relative sleep at or past this many seconds is treated as evasion on its
// own (project rule: one minute or more is reported as malicious, not as
// context). Absolute deadlines are not durations and never qualify.
const longSleepSeconds = 60

// Sleeps shorter than this are routine scheduling, not evidence. Matches
// PyPI's own threshold in backend/app/collectors.py so both ecosystems report
// the same behavior.
const reportableSleepSeconds = 2

type supplementalEvent struct {
	Time             string   `json:"time"`
	Stage            string   `json:"stage"`
	Pid              int32    `json:"pid"`
	Tid              int32    `json:"tid"`
	Comm             string   `json:"comm"`
	Syscall          string   `json:"syscall"`
	Kind             string   `json:"kind"`
	Args             string   `json:"args"`
	Path             string   `json:"path,omitempty"`
	Mode             *uint32  `json:"mode,omitempty"`
	RequestedSeconds *float64 `json:"requested_seconds,omitempty"`
	// Exit-record fields. A request proves intent; only these prove outcome.
	ElapsedSeconds   *float64 `json:"elapsed_seconds,omitempty"`
	Result           string   `json:"result,omitempty"`
	Errno            string   `json:"errno,omitempty"`
	Succeeded        *bool    `json:"succeeded,omitempty"`
	Absolute         bool     `json:"absolute"`
	Harness          bool     `json:"harness"`
	InstallerBinLink bool     `json:"installer_bin_link"`
	SourceFile       string   `json:"source_file"`
}

// straceStatus separates three outcomes that must never look alike: the
// collector never produced an archive, the archive could not be read, and the
// archive was read and held no matching syscall. "The file opened" is not
// evidence of collection -- a collector that fails after creating its output
// leaves a readable empty file behind.
type straceStatus struct {
	Collected    bool   `json:"collected"`
	Available    bool   `json:"available"`
	Records      int    `json:"records"`
	MatchedFiles int    `json:"matched_files"`
	ParseErrors  int    `json:"parse_errors"`
	Error        string `json:"error,omitempty"`
}

func (s straceStatus) ok() bool {
	return s.Collected && s.Available && s.Error == "" && s.ParseErrors == 0 && s.Records > 0
}

var straceLineRE = regexp.MustCompile(`strace\.go:\d+\]\s+\[\s*(\d+):\s*(\d+)\]\s+(.+?)\s+([EX])\s+(nanosleep|clock_nanosleep|chmod|fchmod|fchmodat)\((.*)`)
var chmodModeRE = regexp.MustCompile(`,\s*((?:(?:S_ISUID|S_ISGID|S_ISVTX)\|)*(?:0x[0-9a-fA-F]+|0o[0-7]+))\)\s*$`)
var timespecRE = regexp.MustCompile(`(?i)\bsec\s*[:=]\s*(-?\d+)[,\s]+nsec\s*[:=]\s*(-?\d+)`)
var exitResultRE = regexp.MustCompile(`^\s*=\s*(-?\d+)`)
var exitErrnoRE = regexp.MustCompile(`\berrno=(\d+)`)

// runsc prints the elapsed time as a Go duration, so anything past a minute
// arrives as "1m5.001006993s" rather than "65.001006993s". Take the trailing
// parenthesised token and let time.ParseDuration read the format that wrote it.
var exitElapsedRE = regexp.MustCompile(`\(([^()]+)\)\s*$`)

// parseExitTail reads runsc's " = 0 (0x0) (5.381us)" or
// " = -1 errno=516 (interrupted by signal) (9.3s)" suffix. The elapsed time is
// what separates a request from what actually happened.
func parseExitTail(e *supplementalEvent, tail string) error {
	result := exitResultRE.FindStringSubmatch(tail)
	if result == nil {
		return fmt.Errorf("unrecognized exit result")
	}
	e.Result = result[1]
	succeeded := !strings.HasPrefix(result[1], "-")
	e.Succeeded = &succeeded
	if errno := exitErrnoRE.FindStringSubmatch(tail); errno != nil {
		e.Errno = errno[1]
	}
	if elapsed := exitElapsedRE.FindStringSubmatch(tail); elapsed != nil {
		// A trailing group that is not a duration (e.g. "(operation not
		// permitted)") simply leaves the elapsed time unknown.
		if d, err := time.ParseDuration(strings.TrimSpace(elapsed[1])); err == nil {
			seconds := d.Seconds()
			e.ElapsedSeconds = &seconds
		}
	}
	return nil
}

func parseSupplemental(line, timestamp string) (supplementalEvent, bool, error) {
	var e supplementalEvent
	m := straceLineRE.FindStringSubmatch(line)
	if m == nil {
		return e, false, fmt.Errorf("unrecognized strace record")
	}
	if _, ok := parseTime(timestamp); !ok {
		return e, false, fmt.Errorf("missing event timestamp")
	}
	pid, err := strconv.ParseInt(m[1], 10, 32)
	if err != nil {
		return e, false, err
	}
	tid, err := strconv.ParseInt(m[2], 10, 32)
	if err != nil {
		return e, false, err
	}
	e = supplementalEvent{Time: timestamp, Pid: int32(pid), Tid: int32(tid), Comm: m[3], Syscall: m[5], Args: m[6]}
	exit := m[4] == "X"
	if exit {
		// Split the argument list from the result suffix so both record kinds
		// share one argument parser.
		at := strings.LastIndex(e.Args, ") = ")
		if at < 0 {
			return e, false, fmt.Errorf("unrecognized exit record")
		}
		tail := e.Args[at+1:]
		e.Args = e.Args[:at+1]
		if err := parseExitTail(&e, tail); err != nil {
			return e, false, err
		}
	}
	if strings.Contains(e.Syscall, "chmod") {
		e.Kind = "chmod_attempt"
		if exit {
			e.Kind = "chmod_result"
		}
		if err := parseChmodArgs(&e); err != nil {
			return e, false, err
		}
		return e, true, nil
	}
	e.Kind = "sleep_request"
	if exit {
		e.Kind = "sleep_completed"
	}
	if err := parseSleepArgs(&e); err != nil {
		return e, false, err
	}
	if !exit && !e.Absolute && e.RequestedSeconds != nil && *e.RequestedSeconds >= longSleepSeconds {
		e.Kind = "long_sleep_request"
	}
	return e, true, nil
}

func parseChmodArgs(e *supplementalEvent) error {
	mode := chmodModeRE.FindStringSubmatch(e.Args)
	if mode == nil {
		return fmt.Errorf("unrecognized chmod mode")
	}
	parts := strings.Split(mode[1], "|")
	value, err := strconv.ParseUint(parts[len(parts)-1], 0, 32)
	if err != nil {
		return err
	}
	bits := uint32(value)
	for _, flag := range parts[:len(parts)-1] {
		bits |= map[string]uint32{"S_ISUID": 04000, "S_ISGID": 02000, "S_ISVTX": 01000}[flag]
	}
	e.Mode = &bits
	// Preserve relative paths and spaces. For fchmodat, the pathname is argument two.
	args := strings.TrimSuffix(e.Args, ")")
	at := strings.LastIndex(args, ",")
	if at < 0 {
		return fmt.Errorf("unrecognized chmod arguments")
	}
	args = args[:at]
	if e.Syscall == "fchmodat" {
		if dirfd := strings.Index(args, ","); dirfd >= 0 {
			args = args[dirfd+1:]
		}
	}
	args = strings.TrimSpace(args)
	if space := strings.IndexByte(args, ' '); space >= 0 {
		e.Path = strings.TrimSpace(args[space+1:])
	}
	return nil
}

func parseSleepArgs(e *supplementalEvent) error {
	if e.Syscall == "clock_nanosleep" {
		args := strings.SplitN(e.Args, ",", 3)
		if len(args) < 3 {
			return fmt.Errorf("missing clock flags")
		}
		flag := strings.TrimSpace(args[1])
		flags, err := strconv.ParseUint(flag, 0, 64)
		if flag == "TIMER_ABSTIME" {
			flags, err = 1, nil
		}
		if err != nil {
			return fmt.Errorf("unrecognized clock flags")
		}
		e.Absolute = flags&1 != 0
	}
	spec := timespecRE.FindStringSubmatch(e.Args)
	if spec == nil {
		return fmt.Errorf("unrecognized timespec")
	}
	sec, err := strconv.ParseInt(spec[1], 10, 64)
	if err != nil {
		return err
	}
	ns, err := strconv.ParseInt(spec[2], 10, 64)
	if err != nil || sec < 0 || ns < 0 || ns >= 1e9 {
		return fmt.Errorf("invalid timespec")
	}
	if !e.Absolute {
		seconds := float64(sec) + float64(ns)/1e9
		e.RequestedSeconds = &seconds
	}
	// Absolute deadlines stay in Args; they are not durations.
	return nil
}

// collectorStatus is what collectors/gvisor-strace.py records about its own
// archiving run. It is read instead of inferred so a failed collection can
// never be reported as a clean run that observed nothing.
type collectorStatus struct {
	OK           bool   `json:"ok"`
	Records      int    `json:"records"`
	MatchedFiles int    `json:"matched_files"`
	Error        string `json:"error"`
	Action       string `json:"action"`
}

func loadSupplemental(logDir string, trace []traceEvent, stages []stageAttempt, snapshot []packageSnapshotEntry) ([]supplementalEvent, straceStatus) {
	var events []supplementalEvent
	status := straceStatus{}
	collector, found := readJSONFile[collectorStatus](filepath.Join(logDir, "gvisor-strace-status.json"))
	switch {
	case !found:
		status.Error = "collector status file missing"
	case !collector.OK:
		status.Error = "collector reported failure: " + collector.Error
	default:
		status.Collected = true
		status.MatchedFiles = collector.MatchedFiles
	}
	f, err := os.Open(filepath.Join(logDir, "gvisor-strace.jsonl"))
	if err != nil {
		if status.Error == "" {
			status.Error = err.Error()
		}
		return events, status
	}
	defer f.Close()
	status.Available = true
	resolve := buildStageResolver(stages)
	binPaths := declaredBinPaths(snapshot)
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for scanner.Scan() {
		var record struct {
			Time       string `json:"time"`
			Line       string `json:"line"`
			SourceFile string `json:"source_file"`
		}
		if json.Unmarshal(scanner.Bytes(), &record) != nil {
			status.ParseErrors++
			continue
		}
		event, keep, err := parseSupplemental(record.Line, record.Time)
		if err != nil {
			status.ParseErrors++
			continue
		}
		if !keep {
			continue
		}
		status.Records++
		event.Stage = resolve(event.Time)
		event.SourceFile = record.SourceFile
		event.Harness = isHarnessSyscall(event, trace)
		event.InstallerBinLink = isInstallerBinLink(event, trace, binPaths)
		events = append(events, event)
	}
	if err := scanner.Err(); err != nil {
		status.Error = err.Error()
	}
	if status.Collected && status.Records == 0 && status.Error == "" {
		// The harness itself always chmods its canary and sleeps, so an empty
		// archive means collection broke, never that nothing happened.
		status.Error = "archive held no supplemental records"
	}
	return events, status
}

// latestExec returns the most recent execve this PID performed at or before ts.
func latestExec(pid int32, ts string, trace []traceEvent) *traceEvent {
	var latest *traceEvent
	at, _ := parseTime(ts)
	for i := range trace {
		ev := &trace[i]
		if ev.Type != "syscall/execve" || ev.Data.ContextData.ThreadGroupId != pid {
			continue
		}
		when, ok := parseTime(ev.Time)
		if !ok || when.After(at) {
			continue
		}
		if latest != nil {
			prev, _ := parseTime(latest.Time)
			if when.Before(prev) {
				continue
			}
		}
		latest = ev
	}
	return latest
}

func isSleepKind(kind string) bool { return kind == "sleep_request" || kind == "long_sleep_request" }

// Match the latest observed exec for this PID, its direct PID-1 parent, and
// exact arguments. Do not exempt arbitrary sleep/chmod processes or stages.
func isHarnessSyscall(event supplementalEvent, trace []traceEvent) bool {
	latest := latestExec(event.Pid, event.Time, trace)
	if latest == nil {
		return false
	}
	ts, _ := parseTime(event.Time)
	argv := latest.Data.Argv
	if event.Pid == 1 && len(argv) == 2 && filepath.Base(latest.Data.Pathname) == "sleep" {
		// PID 1 running a bare `sleep <n>` is the harness keepalive by
		// construction: sandbox/entrypoint.sh ends with `exec sleep <n>`, so
		// nothing the package does can occupy that slot. The duration is
		// deliberately not checked.
		//
		// It used to be pinned to "300", which broke the moment entrypoint.sh's
		// keepalive was raised to 900: the exemption stopped matching and the
		// harness's own sleep was reported as a malicious long sleep on every
		// single run. The
		// comment that used to sit here warned about exactly this and still
		// hardcoded the number.
		return isSleepKind(event.Kind) || event.Kind == "sleep_completed"
	}
	if latest.Data.ContextData.ParentThreadGroupId != 1 {
		return false
	}
	// The canary chmod must precede npm startup, not merely be reparented to PID 1.
	for _, ev := range trace {
		if ev.Type != "syscall/execve" {
			continue
		}
		for _, arg := range ev.Data.Argv {
			if arg == "npm" || strings.HasSuffix(arg, "/npm") || strings.HasSuffix(arg, "/npm-cli.js") {
				at, ok := parseTime(ev.Time)
				if ok && !at.After(ts) {
					return false
				}
			}
		}
	}
	return len(argv) == 3 && filepath.Base(latest.Data.Pathname) == "chmod" && argv[1] == "600" &&
		argv[2] == "/home/dev/.aws/credentials" && strings.Contains(event.Syscall, "chmod") &&
		event.Path == argv[2] && event.Mode != nil && *event.Mode == 0600
}

// declaredBinPaths resolves every "bin" entry the installed package.json files
// declare into an absolute path inside the container. Container paths are
// slash-separated wherever the extractor runs, so this uses path, not filepath.
func declaredBinPaths(snapshot []packageSnapshotEntry) map[string]bool {
	paths := map[string]bool{}
	for _, entry := range snapshot {
		if len(entry.Content) == 0 {
			continue
		}
		var manifest struct {
			Bin json.RawMessage `json:"bin"`
		}
		if json.Unmarshal(entry.Content, &manifest) != nil || len(manifest.Bin) == 0 {
			continue
		}
		dir := path.Dir(entry.Path)
		var single string
		if json.Unmarshal(manifest.Bin, &single) == nil {
			paths[path.Join(dir, single)] = true
			continue
		}
		var many map[string]string
		if json.Unmarshal(manifest.Bin, &many) == nil {
			for _, target := range many {
				paths[path.Join(dir, target)] = true
			}
		}
	}
	return paths
}

// npm marks every declared bin executable while installing. That chmod is the
// installer's own bookkeeping, not the package running code, so it is labelled
// rather than dropped: a payload chmod'ing the same file from its own process
// still has a different caller and stays visible.
func isInstallerBinLink(event supplementalEvent, trace []traceEvent, binPaths map[string]bool) bool {
	if !strings.HasPrefix(event.Kind, "chmod") || event.Mode == nil || *event.Mode != 0755 {
		return false
	}
	if !binPaths[event.Path] {
		return false
	}
	latest := latestExec(event.Pid, event.Time, trace)
	if latest == nil {
		return false
	}
	if filepath.Base(latest.Data.Pathname) == "npm" {
		return true
	}
	for _, arg := range latest.Data.Argv {
		if arg == "npm" || strings.HasSuffix(arg, "/npm") || strings.HasSuffix(arg, "/npm-cli.js") {
			return true
		}
	}
	return false
}

// ours reports whether an event belongs to this harness rather than the
// analyzed package -- our keepalive, our canary, or npm's own bin linking.
func ours(e supplementalEvent) bool { return e.Harness || e.InstallerBinLink }

func sleepRequests(raw rawLogs) []supplementalEvent {
	out := []supplementalEvent{}
	for _, e := range raw.Supplemental {
		if ours(e) || !isSleepKind(e.Kind) {
			continue
		}
		if e.Absolute || e.RequestedSeconds != nil && *e.RequestedSeconds >= reportableSleepSeconds {
			out = append(out, e)
		}
	}
	return out
}

func longSleepRequests(raw rawLogs) []supplementalEvent {
	out := []supplementalEvent{}
	for _, e := range raw.Supplemental {
		if !ours(e) && e.Kind == "long_sleep_request" {
			out = append(out, e)
		}
	}
	return out
}

// sleepCompletions are the sleeps that actually finished. A request cut short
// by teardown never appears here, which is the difference between "asked to
// sleep" and "slept".
func sleepCompletions(raw rawLogs) []supplementalEvent {
	out := []supplementalEvent{}
	for _, e := range raw.Supplemental {
		if ours(e) || e.Kind != "sleep_completed" {
			continue
		}
		if e.ElapsedSeconds != nil && *e.ElapsedSeconds >= reportableSleepSeconds {
			out = append(out, e)
		}
	}
	return out
}

func chmodAttempts(raw rawLogs) []supplementalEvent {
	out := []supplementalEvent{}
	for _, e := range raw.Supplemental {
		if !ours(e) && e.Kind == "chmod_attempt" {
			out = append(out, e)
		}
	}
	return out
}

// chmodResults carry the return value, so a denied chmod is no longer reported
// the same way as one that actually changed a file's mode.
func chmodResults(raw rawLogs) []supplementalEvent {
	out := []supplementalEvent{}
	for _, e := range raw.Supplemental {
		if !ours(e) && e.Kind == "chmod_result" {
			out = append(out, e)
		}
	}
	return out
}

func chmodSuccessCount(events []supplementalEvent) int {
	n := 0
	for _, e := range events {
		if e.Succeeded != nil && *e.Succeeded {
			n++
		}
	}
	return n
}
