package main

import (
	"path/filepath"
	"strings"
)

// Raw log files retain their original paths. The parsed fields used by the
// extractor use the established /app and /home/dev attribution rules.
type sandboxIdentity struct {
	Username string `json:"username,omitempty"`
	Home     string `json:"home,omitempty"`
	Workdir  string `json:"workdir,omitempty"`
}

func loadSandboxIdentity(logDir string) (sandboxIdentity, bool) {
	identity, ok := readJSONFile[sandboxIdentity](filepath.Join(logDir, "sandbox-identity.json"))
	if !ok {
		return sandboxIdentity{}, false
	}
	validUsers := map[string]bool{"ubuntu": true, "runner": true, "worker": true, "developer": true}
	validWorkdirs := map[string]bool{"/workspace": true, "/project": true, "/code": true, "/service": true}
	if !validUsers[identity.Username] || identity.Home != "/home/"+identity.Username || !validWorkdirs[identity.Workdir] {
		return sandboxIdentity{}, false
	}
	return identity, true
}

func (identity sandboxIdentity) normalizePath(value string) string {
	if value == identity.Workdir {
		return "/app"
	}
	if value == identity.Home {
		return "/home/dev"
	}
	if strings.HasPrefix(value, identity.Workdir+"/") {
		return "/app/" + strings.TrimPrefix(value, identity.Workdir+"/")
	}
	if strings.HasPrefix(value, identity.Home+"/") {
		return "/home/dev/" + strings.TrimPrefix(value, identity.Home+"/")
	}
	return value
}

func (identity sandboxIdentity) normalizeArgument(value string) string {
	// argv can contain JavaScript or shell source. Only rewrite arguments that
	// are paths (or key=path values), not a code string mentioning a path.
	if strings.HasPrefix(value, identity.Workdir+"/") || value == identity.Workdir ||
		strings.HasPrefix(value, identity.Home+"/") || value == identity.Home {
		return identity.normalizePath(value)
	}
	if key, path, ok := strings.Cut(value, "="); ok &&
		(strings.HasPrefix(path, identity.Workdir+"/") || path == identity.Workdir ||
			strings.HasPrefix(path, identity.Home+"/") || path == identity.Home) {
		return key + "=" + identity.normalizePath(path)
	}
	return value
}

func normalizeHookPaths(events []hookEvent, identity sandboxIdentity) {
	for i := range events {
		e := &events[i]
		e.CallerFile = identity.normalizePath(e.CallerFile)
		if e.OriginFile != nil {
			value := identity.normalizePath(*e.OriginFile)
			e.OriginFile = &value
		}
		e.ParentModule = identity.normalizePath(e.ParentModule)
		e.Specifier = identity.normalizePath(e.Specifier)
	}
}

func normalizeSandboxPaths(raw *rawLogs, identity sandboxIdentity) {
	// traceEvent.Data is parsed from RawData and has json:"-". Marshaling the
	// whole rawLogs value discards it, along with the process lineage needed for
	// attribution. Keep RawData and source payloads untouched.
	for i := range raw.Trace {
		data := &raw.Trace[i].Data
		data.ContextData.Cwd = identity.normalizePath(data.ContextData.Cwd)
		data.FdPath = identity.normalizePath(data.FdPath)
		data.Pathname = identity.normalizePath(data.Pathname)
		for j := range data.Argv {
			data.Argv[j] = identity.normalizeArgument(data.Argv[j])
		}
		for j := range data.Envv {
			data.Envv[j] = identity.normalizeArgument(data.Envv[j])
		}
	}
	for i := range raw.Supplemental {
		raw.Supplemental[i].Args = identity.normalizePath(raw.Supplemental[i].Args)
		raw.Supplemental[i].Path = identity.normalizePath(raw.Supplemental[i].Path)
	}
	normalizeHookPaths(raw.EnvAccess, identity)
	normalizeHookPaths(raw.CodeExec, identity)
	normalizeHookPaths(raw.NetAccess, identity)
	for i := range raw.PackageSnapshot {
		raw.PackageSnapshot[i].Path = identity.normalizePath(raw.PackageSnapshot[i].Path)
	}
	for i := range raw.StaticScan.Files {
		raw.StaticScan.Files[i].Path = identity.normalizePath(raw.StaticScan.Files[i].Path)
	}
	for i := range raw.RequireProbe.Attempts {
		raw.RequireProbe.Attempts[i].Path = identity.normalizePath(raw.RequireProbe.Attempts[i].Path)
	}
	for i := range raw.RequireProbe.CalledFunctions {
		raw.RequireProbe.CalledFunctions[i].Module = identity.normalizePath(raw.RequireProbe.CalledFunctions[i].Module)
		raw.RequireProbe.CalledFunctions[i].Path = identity.normalizePath(raw.RequireProbe.CalledFunctions[i].Path)
	}
	for i := range raw.RequireProbe.ModuleSweep {
		raw.RequireProbe.ModuleSweep[i].Module = identity.normalizePath(raw.RequireProbe.ModuleSweep[i].Module)
	}
	for i := range raw.FSDiff {
		raw.FSDiff[i] = identity.normalizePath(raw.FSDiff[i])
	}
}
