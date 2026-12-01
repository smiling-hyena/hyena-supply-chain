package main

// Parsers for every raw artifact a run produces under logs/<run-id>/. Every
// loader here is tolerant of a missing file (older runs, or a collector that
// failed) -- it returns a zero-value slice/struct instead of erroring, so one
// missing input degrades a specific signal category instead of aborting the
// whole extraction. See README.md's "Known limitations" for what's simply not
// observable at all (mount/setns/unshare syscalls, non-Node HTTPS
// clients, etc.).

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

func readLines(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024) // static-scan.json/gvisor-trace.json lines can be large
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		lines = append(lines, line)
	}
	return lines
}

func readJSONLines[T any](path string) []T {
	var out []T
	for _, line := range readLines(path) {
		var v T
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			continue // one malformed line shouldn't drop the rest of the run's data
		}
		out = append(out, v)
	}
	return out
}

func readJSONFile[T any](path string) (T, bool) {
	var v T
	b, err := os.ReadFile(path)
	if err != nil {
		return v, false
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return v, false
	}
	return v, true
}

func readTextFile(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return string(b), true
}

// ---------------------------------------------------------- gvisor-trace.json

type traceExit struct {
	Result  string `json:"result"`  // int64 -> protojson emits as a quoted string
	Errorno string `json:"errorno"` // ditto
}

type traceContextData struct {
	TimeNs              string `json:"timeNs"`
	ThreadId            int32  `json:"threadId"`
	ThreadGroupId       int32  `json:"threadGroupId"`
	ContainerId         string `json:"containerId"`
	Cwd                 string `json:"cwd"`
	ProcessName         string `json:"processName"`
	ParentThreadGroupId int32  `json:"parentThreadGroupId"`
}

// Superset of every syscall message's fields we care about -- unmarshaling
// `data` into this once per event is simpler than one Go type per message
// and costs nothing since absent JSON fields just stay zero-valued.
type traceData struct {
	ContextData traceContextData `json:"contextData"`
	// execve is the only syscall session.json subscribes to at both
	// /enter and /exit (every other syscall type is /enter-only) -- gVisor
	// sends one wire message per subscribed point, so every real execve
	// produces TWO events: an enter event with no "exit" key at all, and an
	// exit event with one (one enter plus one exit per actual execve call). A pointer
	// distinguishes "no exit
	// key" (nil) from "exit key present, all-zero" (non-nil, since execve
	// only returns to the caller on failure -- see execve(2) -- so a
	// *successful* exit event still has zero result/errorno). Only the exit
	// event should be counted as "one execve happened" -- see
	// execveCommands() in signals_process.go.
	Exit  *traceExit `json:"exit"`
	Sysno string     `json:"sysno"`
	// connect's fd is an int64 (protojson quotes it) and bind/listen's an int32 (a bare
	// number); json.Number takes both spellings, so one field serves every message.
	Fd        json.Number `json:"fd"`
	FdPath    string      `json:"fdPath"`
	Pathname  string      `json:"pathname"`
	Argv      []string    `json:"argv"`
	Envv      []string    `json:"envv"`
	Flags     uint32      `json:"flags"`
	Mode      uint32      `json:"mode"`
	Address   []byte      `json:"address"` // base64 sockaddr bytes -> Go auto-decodes into []byte
	Domain    int32       `json:"domain"`
	PtraceReq string      `json:"request"`
	PtracePid int32       `json:"pid"`

	// sentry/clone: the process (or thread) the clone created. Equal to the
	// context's own ThreadGroupId for a new thread; see lineage.go.
	CreatedThreadGroupId int32 `json:"createdThreadGroupId"`
}

type traceEvent struct {
	Time    string          `json:"time"`
	Type    string          `json:"type"`
	Dropped uint32          `json:"dropped"`
	RawData json.RawMessage `json:"data"`
	Error   string          `json:"error"`

	Data traceData `json:"-"`
}

func loadTraceEvents(logDir string) []traceEvent {
	events := readJSONLines[traceEvent](filepath.Join(logDir, "gvisor-trace.json"))
	for i := range events {
		if len(events[i].RawData) == 0 {
			continue
		}
		_ = json.Unmarshal(events[i].RawData, &events[i].Data)
		events[i].Time = traceOccurrenceTime(events[i])
	}
	return events
}

// sockaddr_in / sockaddr_in6, as passed to connect(2) -- see man 7 ip / ipv6.
// family is native-endian (little-endian on x86_64), port is network byte
// order (big-endian).
func parseSockaddr(raw []byte) (ip string, port uint16, ok bool) {
	if len(raw) < 4 {
		return "", 0, false
	}
	family := uint16(raw[0]) | uint16(raw[1])<<8
	port = uint16(raw[2])<<8 | uint16(raw[3])
	switch family {
	case 2: // AF_INET
		if len(raw) < 8 {
			return "", 0, false
		}
		return strconv.Itoa(int(raw[4])) + "." + strconv.Itoa(int(raw[5])) + "." +
			strconv.Itoa(int(raw[6])) + "." + strconv.Itoa(int(raw[7])), port, true
	case 10: // AF_INET6
		if len(raw) < 24 {
			return "", 0, false
		}
		addr := raw[8:24]
		parts := make([]string, 8)
		for i := 0; i < 8; i++ {
			parts[i] = strconv.FormatUint(uint64(addr[i*2])<<8|uint64(addr[i*2+1]), 16)
		}
		return strings.Join(parts, ":"), port, true
	default:
		return "", 0, false
	}
}

// ------------------------------------------------------------------- dns.log

var dnsQueryRe = regexp.MustCompile(`query\[(\S+)\] (\S+) from (\S+)`)
var dnsReplyRe = regexp.MustCompile(`reply (\S+) is (\S+)`)

// dnsmasq --log-queries=extra puts the client's address/port before each
// query: "1 10.86.0.3/36626 query[A] example.test from 10.86.0.3". The port
// ties the query to its UDP packet (network_actors.go). Older runs logged
// without it, and still parse.
var dnsClientPortRe = regexp.MustCompile(`\d+ \S+/(\d+) query\[`)

type dnsEvent struct {
	Time    string `json:"time"`
	Kind    string `json:"kind"` // "query" or "reply"
	QType   string `json:"q_type,omitempty"`
	Domain  string `json:"domain"`
	From    string `json:"from,omitempty"`
	Address string `json:"address,omitempty"`
	// The querying socket's source port, when dnsmasq logged it.
	ClientPort int `json:"client_port,omitempty"`
	// The asking process's owner, filled with the network signals.
	Owner   string   `json:"owner,omitempty"`
	Carries []string `json:"carries,omitempty"`
	// Which process asked (queries only): see network_actors.go.
	networkActor
}

func loadDNSLog(logDir string) []dnsEvent {
	var out []dnsEvent
	for _, line := range readLines(filepath.Join(logDir, "dns.log")) {
		// collectors/dns-log.sh prepends `docker logs -t`'s own RFC3339Nano
		// timestamp -- dnsmasq's own prefix has no year/timezone, so that's
		// the only timestamp worth trusting.
		ts, rest := "", line
		if sp := strings.IndexByte(line, ' '); sp > 0 {
			ts, rest = line[:sp], line[sp+1:]
		}
		if m := dnsQueryRe.FindStringSubmatch(rest); m != nil {
			event := dnsEvent{Time: ts, Kind: "query", QType: m[1], Domain: m[2], From: m[3]}
			if p := dnsClientPortRe.FindStringSubmatch(rest); p != nil {
				event.ClientPort, _ = strconv.Atoi(p[1])
			}
			out = append(out, event)
		} else if m := dnsReplyRe.FindStringSubmatch(rest); m != nil {
			out = append(out, dnsEvent{Time: ts, Kind: "reply", Domain: m[1], Address: m[2]})
		}
	}
	return out
}

// ---------------------------------------------------------------- netsim.json

type netsimEvent struct {
	Time              string            `json:"time"`
	CaptureID         string            `json:"capture_id,omitempty"`
	Scheme            string            `json:"scheme"`
	SNI               string            `json:"sni"`
	Client            string            `json:"client"`
	Method            string            `json:"method"`
	Path              string            `json:"path"`
	Headers           map[string]string `json:"headers"`
	Body              string            `json:"body"`
	DeclaredBodyBytes *int              `json:"declared_body_bytes,omitempty"`
	CapturedBodyBytes int               `json:"captured_body_bytes,omitempty"`
	BodySHA256        string            `json:"body_sha256,omitempty"`
	BodyEncoding      string            `json:"body_encoding,omitempty"`
	BodyCaptureStatus string            `json:"body_capture_status,omitempty"`
	Error             string            `json:"error"`

	// The client's source port (recorded by newer netsim versions): it names
	// the SYN in the capture, and so the process. See network_actors.go.
	ClientPort int `json:"client_port,omitempty"`
	// Which process made the request; filled after loading, not read from netsim.
	networkActor
}

func loadNetsim(logDir string) []netsimEvent {
	events := readJSONLines[netsimEvent](filepath.Join(logDir, "netsim.json"))
	for i := range events {
		events[i].Headers = lowerRequestHeaders(events[i].Headers)
	}
	return events
}

// -------------------------------------------------------------- resource.json

type resourceSample struct {
	Time  string `json:"time"`
	Stats struct {
		CPUPerc  string `json:"CPUPerc"`
		MemPerc  string `json:"MemPerc"`
		MemUsage string `json:"MemUsage"`
		PIDs     string `json:"PIDs"`
	} `json:"stats"`
}

func loadResource(logDir string) []resourceSample {
	return readJSONLines[resourceSample](filepath.Join(logDir, "resource.json"))
}

// -------------------------------------------------- env-access.log / code-exec.log

type hookEvent struct {
	Time           string `json:"time"`
	Pid            int    `json:"pid"`
	Ppid           int    `json:"ppid"`
	CallerFile     string `json:"caller_file,omitempty"`
	CallerLine     int    `json:"caller_line,omitempty"`
	CallerInternal bool   `json:"caller_internal,omitempty"`
	// The first frame that is neither hook.cjs nor Node's own code -- whose
	// code actually asked, when the immediate caller is node:child_process or
	// the loader. Absent in logs from before hook.cjs recorded it; present but
	// empty when the whole stack was Node's (see attribution.go's hookOwner).
	OriginFile *string `json:"origin_file,omitempty"`
	OriginLine int     `json:"origin_line,omitempty"`
	ErrorCode  string  `json:"error_code,omitempty"` // code: require_error
	// require: the module resolved to a sandbox stand-in (sandbox/stubs) because the package
	// neither declared nor shipped it. What ran after it ran against the stand-in, not the library.
	Stubbed bool `json:"stubbed,omitempty"`
	// Provenance hook.cjs records for decodes and for eval/Function/vm. Seq is
	// per process; an exec whose source contains a decode's output carries
	// that decode's Seq in DecodedMatchSeq. Pointers keep "not recorded" (older
	// logs) apart from "recorded, none".
	Seq             int    `json:"seq,omitempty"`
	OutputSHA256    string `json:"output_sha256,omitempty"`
	SourceSHA256    string `json:"source_sha256,omitempty"`
	DecodedMatchSeq *int   `json:"decoded_match_seq,omitempty"`
	ShippedLiteral  *bool  `json:"shipped_literal,omitempty"`
	// Filled by the extractor, not the hook: see attribution.go.
	Owner        string   `json:"owner,omitempty"`
	Trigger      string   `json:"trigger,omitempty"`
	Type         string   `json:"type"`
	Key          string   `json:"key,omitempty"`           // env: get
	API          string   `json:"api,omitempty"`           // env: host_info (os.hostname, ...)
	Count        int      `json:"count,omitempty"`         // env: enumerate
	Source       string   `json:"source,omitempty"`        // code: eval/vm_*
	Args         []string `json:"args,omitempty"`          // code: function_ctor
	Specifier    string   `json:"specifier,omitempty"`     // code: require
	ParentModule string   `json:"parent_module,omitempty"` // code: require
	Via          string   `json:"via,omitempty"`           // code: base64_decode
	Input        string   `json:"input,omitempty"`         // code: base64_decode
	// net: connect -- the host it was asked to reach, the established socket's
	// own end and its peer, and when connect() was called; net: lookup -- the
	// name asked for.
	Host          string `json:"host,omitempty"`
	LocalPort     int    `json:"local_port,omitempty"`
	RemoteAddress string `json:"remote_address,omitempty"`
	RemotePort    int    `json:"remote_port,omitempty"`
	StartedAt     string `json:"started_at,omitempty"`
	Hostname      string `json:"hostname,omitempty"`
}

func loadEnvAccess(logDir string) []hookEvent {
	return readJSONLines[hookEvent](filepath.Join(logDir, "env-access.log"))
}

func loadCodeExec(logDir string) []hookEvent {
	return readJSONLines[hookEvent](filepath.Join(logDir, "code-exec.log"))
}

// net-access.log: which code opened each connection and looked up each name
// (hook.cjs, newer runs). Absent in older runs.
func loadNetAccess(logDir string) []hookEvent {
	return readJSONLines[hookEvent](filepath.Join(logDir, "net-access.log"))
}

// ----------------------------------------------------------- package-snapshot.json

type packageSnapshotEntry struct {
	Path    string          `json:"path"`
	Content json.RawMessage `json:"content"`
	Error   string          `json:"error"`
}

type packageManifest struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Scripts              map[string]string `json:"scripts"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

func loadPackageSnapshot(logDir string) []packageSnapshotEntry {
	entries, _ := readJSONFile[[]packageSnapshotEntry](filepath.Join(logDir, "package-snapshot.json"))
	return entries
}

// -------------------------------------------------------------- static-scan.json

type staticScanFile struct {
	Path           string         `json:"path"`
	Size           int64          `json:"size"`
	Skipped        string         `json:"skipped"`
	Entropy        float64        `json:"entropy"`
	SuspiciousAPIs map[string]int `json:"suspicious_apis"`
	RequireTargets []string       `json:"require_targets"`
}

type staticScanResult struct {
	ScannedFiles int              `json:"scanned_files"`
	Files        []staticScanFile `json:"files"`
}

func loadStaticScan(logDir string) staticScanResult {
	v, _ := readJSONFile[staticScanResult](filepath.Join(logDir, "static-scan.json"))
	return v
}

// -------------------------------------------------------------- require-probe.json

type requireProbeEntry struct {
	Name           string `json:"name"`
	Required       bool   `json:"required"`
	EntryPoint     string `json:"entry_point,omitempty"`
	EntryPointKind string `json:"entry_point_kind,omitempty"`
	Error          string `json:"error,omitempty"`
	Output         string `json:"output,omitempty"`
	// Which files the probe fell back to when require(dir) could not resolve an
	// entry point. Without this field the struct silently dropped it on decode:
	// A sandbox run once recorded require-probe.json files listing loaded
	// fallback targets, and none of them survived into summary.json, so the
	// adapter, the model and the report all saw "required: true" with no way to
	// tell a normal entry-point load from a fallback that reached auto.js.
	FallbackLoaded []string `json:"fallback_loaded,omitempty"`
	// Why it did not load (sandbox/instrument/failure-kind.cjs). Empty on
	// runs recorded before the probe classified failures.
	FailureKind        string `json:"failure_kind,omitempty"`
	MissingDependency  string `json:"missing_dependency,omitempty"`
	DependencyDeclared bool   `json:"dependency_declared,omitempty"`
}

// entryPointAttempt is one candidate require-probe.js tried while resolving
// what to load -- see sandbox/instrument/entry-resolve.cjs's priority order
// (exports > main > module > browser > index.js > fallback). Kept even for
// failed candidates so npm_adapter.py can tell NO_ENTRY_POINT (nothing
// declared, nothing found) apart from DECLARED_ENTRY_MISSING (a field named
// a path that isn't actually there).
type entryPointAttempt struct {
	Kind           string `json:"kind"`
	Declared       string `json:"declared"`
	Path           string `json:"path,omitempty"`
	Loader         string `json:"loader,omitempty"`
	OK             bool   `json:"ok"`
	Missing        bool   `json:"missing,omitempty"`
	OutsidePackage bool   `json:"outsidePackage,omitempty"`
	Error          string `json:"error,omitempty"`
}

// calledFunctionEntry is one traversal candidate require-probe.js actually
// invoked (see require-probe.js's runCandidates) after loading the modules --
// distinct from just requiring them, since real payloads are commonly gated
// behind an init()/setup()-style call rather than firing on load alone.
//
// Outcome is the field that matters, and the two success values are not
// interchangeable. "returned" with observed behavior means the call reached a
// payload; "returned" with nothing observed means the function ran but a
// condition inside it was not satisfied, which argument synthesis cannot fix.
// "exception" -- overwhelmingly TypeError -- means the arguments were the
// wrong shape, which argument synthesis is exactly what fixes. Counting those
// together would hide which of the two problems a package actually has.
//
//	returned       call completed (promise settled, generator advanced)
//	rejected       returned a promise that rejected -- reached, then failed
//	exception      threw synchronously; see ErrorType
//	timeout        returned a promise that never settled
//	skipped_budget the call budget ran out before this candidate
//	not_attempted  the export vanished between traversal and calling
type calledFunctionEntry struct {
	ID     int    `json:"id"`
	Time   string `json:"time"`
	Module string `json:"module,omitempty"`
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	// function, async_function, generator, async_generator, class, ambiguous, getter
	Outcome string `json:"outcome"`
	// Which argument-synthesis strategy produced this call's arguments. The
	// per-strategy success rate is the number that says whether more type
	// information would buy anything.
	ArgStrategy string `json:"arg_strategy,omitempty"`
	Arity       int    `json:"arity,omitempty"`
	// How many times a generator was advanced. Calling a generator function
	// runs none of its body, so zero here means nothing executed at all.
	Advanced int `json:"advanced,omitempty"`
	// True when the call failed as a function and succeeded with `new` -- a
	// transpiled class, indistinguishable from a function in source.
	UsedNew    bool   `json:"used_new,omitempty"`
	ErrorType  string `json:"error_type,omitempty"`
	Error      string `json:"error,omitempty"`
	DurationMs int    `json:"duration_ms,omitempty"`
	// Time to the synchronous return vs. time to the promise settling. For an
	// async function these differ, and the gap is the window in which the body
	// actually ran.
	SettleMs int    `json:"settle_ms,omitempty"`
	Output   string `json:"output,omitempty"`
}

// binProbeEntry is what happened running one package.json "bin" entry npm
// installed (via its node_modules/.bin/<command> symlink) -- covers CLI
// tools, whose real behavior often isn't reachable via require() at all.
type binProbeEntry struct {
	Name     string `json:"name"`
	Command  string `json:"command"`
	ExitCode *int   `json:"exitCode"`
	Signal   string `json:"signal,omitempty"`
	TimedOut bool   `json:"timedOut,omitempty"`
	Output   string `json:"output,omitempty"`
	Error    string `json:"error,omitempty"`
}

// moduleSweepEntry is one non-entry-point module require-probe.js loaded on
// its own (see require-probe.js's sweepModules). Resolving an entry point runs
// only that file's top-level code; a package's import-time payload routinely
// sits in a file no entry point reaches, so every other module in the package
// is loaded too. Failures are ordinary here -- a browser bundle or a build
// script expecting argv simply won't load -- which is why each is recorded
// individually rather than collapsed into one pass/fail for the sweep.
type moduleSweepEntry struct {
	Module  string `json:"module"`
	OK      bool   `json:"ok"`
	Loader  string `json:"loader,omitempty"`
	Error   string `json:"error,omitempty"`
	Output  string `json:"output,omitempty"`
	Skipped string `json:"skipped,omitempty"`
}

type requireProbeResult struct {
	Probed          []requireProbeEntry   `json:"probed"`
	BinProbed       []binProbeEntry       `json:"bin_probed"`
	EntryPoint      string                `json:"entry_point,omitempty"`
	EntryPointKind  string                `json:"entry_point_kind,omitempty"`
	FallbackUsed    bool                  `json:"fallback_used,omitempty"`
	FallbackLoaded  []string              `json:"fallback_loaded,omitempty"`
	Attempts        []entryPointAttempt   `json:"attempts,omitempty"`
	CalledFunctions []calledFunctionEntry `json:"called_functions,omitempty"`
	ModuleSweep     []moduleSweepEntry    `json:"module_sweep,omitempty"`
	// Enumerated is every module the sweep found; Loaded is how many actually
	// imported. BudgetExhausted separates "this package has nothing else" from
	// "we ran out of time", which is the difference between a finished sweep
	// and a raised budget.
	ModuleSweepEnumerated      int    `json:"module_sweep_enumerated,omitempty"`
	ModuleSweepLoaded          int    `json:"module_sweep_loaded,omitempty"`
	ModuleSweepBudgetExhausted bool   `json:"module_sweep_budget_exhausted,omitempty"`
	Error                      string `json:"error,omitempty"`
}

func loadRequireProbe(logDir string) requireProbeResult {
	v, ok := readJSONFile[requireProbeResult](filepath.Join(logDir, "require-probe.json"))
	if !ok {
		v.Error = "require_probe_missing_or_invalid_output"
	} else if len(v.Probed) == 0 && v.Error == "" {
		v.Error = "require_probe_no_targets"
	}
	return v
}

// ------------------------------------------------------------------ fs-diff.log

func loadFSDiff(logDir string) []string {
	return readLines(filepath.Join(logDir, "fs-diff.log"))
}

// ------------------------------------------------------------- package-files.log
//
// What the tarball carries, listed before the run from the archive index alone.
// fs-diff cannot tell a file the package brought from a file it wrote: npm unpacks
// the tarball after the start marker, so everything the package ships looks new.
func loadPackageFiles(logDir string) []string {
	return readLines(filepath.Join(logDir, "package-files.log"))
}

func loadExitCode(logDir string) string {
	s, ok := readTextFile(filepath.Join(logDir, "exit-code.txt"))
	if !ok {
		return "unknown"
	}
	return strings.TrimSpace(s)
}

// networkInfo contains only this run's sandbox control-plane addresses.  The
// network is assigned dynamically, so signal extraction must never depend on
// a shared subnet constant.
type networkInfo struct {
	GatewayIP   string `json:"gateway_ip"`
	ContainerIP string `json:"container_ip"`
	NetsimIP    string `json:"netsim_ip"`
}

func loadNetworkInfo(logDir string) networkInfo {
	v, _ := readJSONFile[networkInfo](filepath.Join(logDir, "network-info.json"))
	return v
}

// ------------------------------------------------------------------ stages.jsonl

// stageAttempt is one pipeline step run.sh's own `run_stage` helper wrapped
// (install, require-probe, fs-diff, static-scan, dns/netsim collection,
// signal extraction, ...) -- see run.sh's STAGE_LOG. Written even when the
// step failed/timed out, specifically so a run that hit INSTALL_TIMEOUT_S
// still has a record of everything that ran *after* that failure instead of
// the whole extraction silently never happening (the bug this replaces).
type stageAttempt struct {
	Name      string `json:"stage"`
	Status    string `json:"status"` // succeeded | failed | timeout | skipped
	ExitCode  *int   `json:"exit_code"`
	StartedAt string `json:"started_at"`
	EndedAt   string `json:"ended_at"`
}

func loadStages(logDir string) []stageAttempt {
	return readJSONLines[stageAttempt](filepath.Join(logDir, "stages.jsonl"))
}

// observability-failed.flag holds one required-collector name per line (see
// run.sh) if netsim/dns/gvisor-trace/tcpdump failed to start -- their
// absence means "nothing observed" would otherwise be indistinguishable from
// a genuinely inert package, so run.sh fails this closed instead of
// continuing to look normal.
func loadObservabilityFailures(logDir string) []string {
	return readLines(filepath.Join(logDir, "observability-failed.flag"))
}

// resource-limit-unverified.flag holds one required-safety-property name per
// line (see run.sh) if pids-limit/--memory couldn't be empirically confirmed
// enforced under this run's runtime -- gVisor's forbidden --ignore-cgroups
// setting silently drops that enforcement without erroring, so run.sh probes it for
// real (collectors/verify-resource-limits.sh) instead of trusting the flags
// alone, and fails this closed the same way as an observability collector
// failure -- distinct field/reason (SANDBOX_START_FAILED, not
// OBSERVABILITY_FAILED) since this is about whether it's safe to run
// untrusted code at all, not about whether we can see what it did.
func loadResourceLimitFailures(logDir string) []string {
	return readLines(filepath.Join(logDir, "resource-limit-unverified.flag"))
}
