package main

import "strings"

var sensitivePathPatterns = []string{
	"/.ssh/", "/.aws/", "/.npmrc", "/.gnupg/", "/.docker/config.json", "/.kube/",
	"/etc/passwd", "/etc/shadow", "/etc/hosts",
}

var autostartPathPatterns = []string{
	"/.bashrc", "/.bash_profile", "/.profile", "/.zshrc",
	"/etc/cron.d/", "/etc/cron.daily/", "/etc/cron.hourly/",
	"/etc/systemd/system/", "/.config/autostart/",
}

// npm's own housekeeping (cache, config) lives outside /app and would
// otherwise flag on every single run, benign or not. The target container
// runs as the non-root "dev" user (see sandbox/base.Dockerfile), whose home is
// /home/dev -- /root/* is kept too in case that ever reverts. The user and its
// home used to be node:20-slim's own "node" and /home/node; they were moved,
// and every /home/dev here has to follow base.Dockerfile.
var benignOutsidePackagePrefixes = []string{
	"/root/.npm/", "/root/.cache/", "/root/.config/npm/",
	"/home/dev/.npm/", "/home/dev/.cache/", "/home/dev/.config/npm/",
}

// Ancestor directories of the paths above (and of /tmp/.dast-* markers) whose
// *own* mtime changes as a side effect -- e.g. the very first npm run in a
// fresh container creates .npm for the first time, which updates its parent
// directory's mtime too. These show up as "changed" on essentially every run
// regardless of what the package actually did, so they carry no signal.
// /app, /tmp, and
// /home/dev are also each their own tmpfs mount now (run.sh's docker
// create), which is exactly why fs-diff.sh no longer uses `find -xdev` --
// but that also means their own mountpoint entries always show up as
// "changed" the moment anything inside them does.
var benignOutsidePackageExact = map[string]bool{
	"/": true, "/root": true, "/tmp": true, "/home/dev": true,
	"/root/.npm": true, "/root/.cache": true, "/root/.config": true, "/root/.config/npm": true,
	"/home/dev/.npm": true, "/home/dev/.cache": true, "/home/dev/.config": true, "/home/dev/.config/npm": true,
}

// Canary credentials sandbox/entrypoint.sh plants before the install: a fake AWS key whose theft
// is what signals_network.go's exfil matcher looks for. fs-diff sees the files *we* created, so
// without this every run reported a write outside the package directory plus a sensitive-path hit
// -- a harmless package would score like a malicious one. A package that rewrites the canary in place is the one case this hides; reading it,
// which is what the canary exists to catch, is observed through the syscall stream and the
// sinkhole instead.
var harnessCanaryPaths = map[string]bool{
	"/home/dev/.aws": true, "/home/dev/.aws/credentials": true,
	"/root/.aws": true, "/root/.aws/credentials": true,
}

// Files created by the probe's own synthesized arguments. When a function takes
// a parameter named `path`/`file`/`dest`, require-probe hands it one of these
// (see sandbox/instrument/argsynth.cjs's PROBE_PATH_PREFIX) and the function
// may well write there -- which is the point, but it is our write, not the
// package's. /tmp is mounted exec precisely so a payload dropping a file and
// running it is visible, so without this exclusion the probe manufactures the
// exact signal it exists to detect. Same reasoning as the canary paths above.
// Files the probe itself writes into the container. Three kinds: the paths
// handed to functions that take a path-shaped argument (argsynth.cjs), the
// per-batch spec and result files the call runner exchanges with its workers
// (batch-runner.cjs), and the candidate/progress streams. All of them land
// outside /app, so without this every run reports the harness writing outside
// the package directory -- on most benign runs before this existed.
var probeArtifactPrefixes = []string{
	"/tmp/.dast-probe",
	"/tmp/dast-batch-",
	"/tmp/dast-solo-",
	"/tmp/.dast-call-",
}

func isProbeArtifact(p string) bool {
	for _, prefix := range probeArtifactPrefixes {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

type filesystemSignals struct {
	// An attempt is the request; a result carries the return value, so a chmod
	// that was denied is not reported the same way as one that took effect.
	ChmodAttempts     []supplementalEvent `json:"chmod_attempts"`
	ChmodResults      []supplementalEvent `json:"chmod_results"`
	ChangedPaths      []string            `json:"changed_paths"`
	OutsidePackageDir []string            `json:"outside_package_dir"`
	AgentConfigWrites []string            `json:"agent_config_writes"`
	SensitivePathHits []string            `json:"sensitive_path_hits"`
	AutostartWrites   []string            `json:"autostart_writes"`
	KnownGaps         []string            `json:"known_gaps"`
}

func buildFilesystemSignals(raw rawLogs) filesystemSignals {
	var outside, agentConfig, sensitive, autostart []string
	// changed_paths stays the raw fs-diff minus only this probe's own writes.
	// The canary is deliberately still listed there -- it is a real change to
	// the filesystem, and hiding it would misreport what the run touched; it is
	// excluded from the *derived* signals below, where it would otherwise read
	// as the package writing outside its directory.
	changed := make([]string, 0, len(raw.FSDiff))
	for _, entry := range raw.FSDiff {
		if p := strings.TrimSpace(entry); p != "" && !isProbeArtifact(p) {
			changed = append(changed, entry)
		}
	}
	shipped := shippedPaths(raw.PackageFiles)
	shippedDirs := shippedDirectories(raw.PackageFiles)
	target := targetPackageName(raw)
	for _, entry := range raw.FSDiff {
		p := strings.TrimSpace(entry)
		if p == "" || p == "/samples" || strings.HasPrefix(p, "/samples/") || harnessCanaryPaths[p] || isProbeArtifact(p) {
			continue
		}
		// What the package shipped, unpacked by the harness (/app/.hyena-local/package/) or by npm
		// (/app/node_modules/<its name>/), is the tarball's content, not something the package
		// wrote. A directory counts when it holds a shipped file: the fs-diff lists the folders
		// themselves (`dist/plugins/.agents`), and the tarball index lists files only.
		shippedCopy := inOwnTree(p, target) && (isShipped(p, shipped) || isShipped(p, shippedDirs))
		if isAgentConfigPath(p) {
			// A package that ships a .claude/.codex/.agents folder has it unpacked into the
			// installed tree by npm: that is the tarball's content, not a write. Only that
			// copy is exempt; the same name in the home directory, the project root or
			// anywhere else counts even when the tarball carries a file of that name.
			if !shippedCopy {
				agentConfig = append(agentConfig, p)
			}
		} else if !strings.HasPrefix(p, "/app/") && p != "/app" && !hasAnyPrefix(p, benignOutsidePackagePrefixes) && !benignOutsidePackageExact[p] {
			outside = append(outside, p)
		}
		if shippedCopy {
			// A shipped .npmrc or .profile unpacked into the package's own tree is not a write to
			// the user's files; the same name anywhere else still counts.
			continue
		}
		if containsAny(p, sensitivePathPatterns) {
			sensitive = append(sensitive, p)
		}
		if containsAny(p, autostartPathPatterns) {
			autostart = append(autostart, p)
		}
	}
	return filesystemSignals{
		ChmodAttempts:     chmodAttempts(raw),
		ChmodResults:      chmodResults(raw),
		ChangedPaths:      orEmpty(changed),
		OutsidePackageDir: orEmpty(outside),
		AgentConfigWrites: orEmpty(agentConfig),
		SensitivePathHits: orEmpty(sensitive),
		AutostartWrites:   orEmpty(autostart),
		KnownGaps: []string{
			"changed_paths lists everything newer than container start (find -newer) -- it can't distinguish 'newly created' from 'modified in place', only 'touched since the run began'.",
			"chmod_attempts and chmod_results exclude npm's own chmod on a package's declared bin entries (installer bookkeeping, labelled installer_bin_link in events.jsonl). A chmod of the same path from any other process is still reported.",
		},
	}
}

func isAgentConfigPath(p string) bool {
	for _, name := range []string{".claude", ".codex", ".agents"} {
		if strings.HasSuffix(p, "/"+name) || strings.Contains(p, "/"+name+"/") {
			return true
		}
	}
	return false
}

func containsAny(s string, patterns []string) bool {
	for _, p := range patterns {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// inOwnTree reports whether p is inside the analysed package's own unpacked tree: the harness's
// extraction (/app/.hyena-local/package/) or npm's install directory (/app/node_modules/<name>/).
// The install directory needs the package name; without it any /app/node_modules/ path is taken
// as before.
func inOwnTree(p, target string) bool {
	if p == "/app/.hyena-local/package" || strings.HasPrefix(p, "/app/.hyena-local/package/") {
		return true
	}
	if target == "" {
		return strings.HasPrefix(p, "/app/node_modules/")
	}
	root := "/app/node_modules/" + target
	return p == root || strings.HasPrefix(p, root+"/")
}
