package main

import "strings"

var ciEnvVarNames = map[string]bool{
	"CI": true, "CONTINUOUS_INTEGRATION": true, "GITHUB_ACTIONS": true, "GITLAB_CI": true,
	"TRAVIS": true, "JENKINS_URL": true, "CIRCLECI": true, "BUILDKITE": true,
	"TEAMCITY_VERSION": true, "APPVEYOR": true, "BITBUCKET_BUILD_NUMBER": true,
}

var vmFingerprintPathPrefixes = []string{
	"/proc/cpuinfo", "/sys/class/dmi/", "/proc/sys/kernel/osrelease", "/proc/scsi/scsi", "/sys/hypervisor/",
}

type fileAccessEvent struct {
	Time     string `json:"time"`
	Pid      int32  `json:"pid"`
	Pathname string `json:"pathname"`
}

// sleepThenActivity is the "slept, then kept working" shape -- the completion
// of a sleep followed by more activity in the same stage. Mirrors PyPI's
// build_evasion_signals so both ecosystems call the same behavior the same
// thing (see PyPI/backend/app/signals.py).
type sleepThenActivity struct {
	Time             string   `json:"time"`
	Stage            string   `json:"stage"`
	Pid              int32    `json:"pid"`
	RequestedSeconds *float64 `json:"requested_seconds,omitempty"`
	ElapsedSeconds   *float64 `json:"elapsed_seconds,omitempty"`
	EventsAfter      int      `json:"events_after"`
}

type evasionSignals struct {
	// Requests, completions and the one-minute rule are three different
	// claims. A request is intent, a completion is what actually happened, and
	// LongSleepRequests is the project's "one minute or more is malicious" line.
	SleepRequests           []supplementalEvent `json:"sleep_requests"`
	LongSleepRequests       []supplementalEvent `json:"long_sleep_requests"`
	SleepCompletions        []supplementalEvent `json:"sleep_completions"`
	SleepThenActivity       []sleepThenActivity `json:"sleep_then_activity"`
	CIEnvVarChecks          []hookEvent         `json:"ci_env_var_checks"`
	VMFingerprintFileAccess []fileAccessEvent   `json:"vm_fingerprint_file_access"`
	// os.hostname()/os.userInfo()/os.networkInterfaces() calls from the
	// package's own code (hook.cjs). On their own they are ordinary; what
	// is worth surfacing is reading them and then doing nothing on the
	// network -- the shape of a recon template that recognised the sandbox.
	// summary.go derives that from these and the network counts.
	HostInfoReads []hookEvent `json:"host_info_reads"`
	KnownGaps     []string    `json:"known_gaps"`
}

// buildSleepThenActivity counts what happened after each completed sleep,
// inside the stage that sleep finished in.
func buildSleepThenActivity(raw rawLogs, events []timelineEvent) []sleepThenActivity {
	out := []sleepThenActivity{}
	for _, sleep := range sleepCompletions(raw) {
		woke, ok := parseTime(sleep.Time)
		if !ok {
			continue
		}
		after := 0
		for _, e := range events {
			if e.Stage != sleep.Stage || e.Source == "gvisor_strace" {
				continue
			}
			if at, ok := parseTime(e.Time); ok && at.After(woke) {
				after++
			}
		}
		if after > 3 {
			out = append(out, sleepThenActivity{
				Time: sleep.Time, Stage: sleep.Stage, Pid: sleep.Pid,
				RequestedSeconds: sleep.RequestedSeconds, ElapsedSeconds: sleep.ElapsedSeconds,
				EventsAfter: after,
			})
		}
	}
	return out
}

func buildEvasionSignals(raw rawLogs, events []timelineEvent) evasionSignals {
	var ciChecks []hookEvent
	for _, e := range raw.EnvAccess {
		if e.Type == "get" && ciEnvVarNames[e.Key] {
			ciChecks = append(ciChecks, e)
		}
	}

	var vmAccess []fileAccessEvent
	for _, ev := range raw.Trace {
		if ev.Type != "syscall/open" {
			continue
		}
		p := ev.Data.Pathname
		if p == "" {
			p = ev.Data.FdPath
		}
		for _, prefix := range vmFingerprintPathPrefixes {
			if strings.HasPrefix(p, prefix) {
				vmAccess = append(vmAccess, fileAccessEvent{Time: ev.Time, Pid: ev.Data.ContextData.ThreadGroupId, Pathname: p})
				break
			}
		}
	}

	var hostInfo []hookEvent
	attr := newAttributor(raw, execveCommands(raw))
	for _, e := range attr.attributeHooks(raw.EnvAccess) {
		if e.Type == "host_info" && !isNonPackageOwner(e.Owner) {
			hostInfo = append(hostInfo, e)
		}
	}

	return evasionSignals{
		HostInfoReads:           orEmpty(hostInfo),
		SleepRequests:           sleepRequests(raw),
		LongSleepRequests:       longSleepRequests(raw),
		SleepCompletions:        sleepCompletions(raw),
		SleepThenActivity:       buildSleepThenActivity(raw, events),
		CIEnvVarChecks:          orEmpty(ciChecks),
		VMFingerprintFileAccess: orEmpty(vmAccess),
		KnownGaps: []string{
			"sleep_requests records relative requests of at least two seconds and absolute deadlines; long_sleep_requests is the subset of at least 60 seconds, which this project reports as malicious on its own. Absolute deadlines are not durations and never enter long_sleep_requests.",
			"sleep_completions and sleep_then_activity come from the syscall's exit record, so they show what was actually slept and what ran afterwards; a request that teardown cut short appears only in sleep_requests.",
			"host_info_reads only sees Node code calling the os module (see hook.cjs); a shell script running `hostname` or reading /etc/hostname is a process or file event instead.",
			"ci_env_var_checks only sees Node processes checking process.env (see hook.cjs) -- a non-Node lifecycle script checking the same variables via getenv(3) is invisible here.",
		},
	}
}
