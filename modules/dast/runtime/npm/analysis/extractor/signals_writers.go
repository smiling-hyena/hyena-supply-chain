package main

import (
	"encoding/json"
	"path"
	"strings"
)

// Who wrote a file that later ran.
//
// dropped_then_executed pairs "fs-diff says this path changed" with "execve
// ran this path". That shape is also made by ordinary installs: npm unpacking an optional
// dependency's prebuilt binary, node-gyp compiling an addon and the build
// running it. The pairing never asked who wrote the file. The gVisor session
// traces openat (session-npm.json), and an open with a write or create flag
// names the writer, so the question can now be answered.
const (
	originInstaller  = "installer"  // npm unpacked it: a dependency's own tarball
	originBuildTool  = "build_tool" // a compiler/linker/build driver produced it
	originDownloader = "downloader" // curl/wget wrote it
	originUnknown    = "unknown"    // some other process, or no openat was seen
)

// Linux open(2) flags, as the trace reports them.
const (
	oWronly = 0x1
	oRdwr   = 0x2
	oCreat  = 0x40
	oTrunc  = 0x200
)

// Executables that produce other executables as their job. The writer is
// matched on its exec'd basename, so a package's own script named "cc" in its
// directory still counts -- but that script then shows up as the executed
// file's writer only if it really compiled something.
var buildToolBasenames = map[string]bool{
	"cc": true, "gcc": true, "g++": true, "c++": true, "clang": true, "clang++": true,
	"ld": true, "ld.bfd": true, "ld.gold": true, "ld.lld": true, "collect2": true, "as": true,
	"cc1": true, "cc1plus": true, "make": true, "gmake": true, "cmake": true, "ninja": true,
	"go": true, "cargo": true, "rustc": true, "zig": true,
}

// node-gyp and its kin run under node, so the basename is "node"; the script
// path is what names the tool.
var buildToolScripts = []string{"/node-gyp/", "/node-gyp-build/", "/cmake-js/", "/prebuild/"}

type droppedExec struct {
	execCommand
	WriterPid  int32  `json:"writer_pid,omitempty"`
	WriterExe  string `json:"writer_exe,omitempty"`
	FileOrigin string `json:"file_origin"`
}

type fileWriter struct {
	pid  int32
	time string
}

// firstWriters maps each path to the first process that opened it for writing.
// A relative pathname is resolved against the opening process's cwd, which is
// what openat(AT_FDCWD, ...) does; a dirfd-relative one against its fdPath.
func firstWriters(trace []traceEvent) map[string]fileWriter {
	out := map[string]fileWriter{}
	for _, ev := range trace {
		// gVisor names the point "syscall/open" for both open(2) and
		// openat(2) (sysno 257 arrives under that name), so match the family.
		if !strings.HasPrefix(ev.Type, "syscall/open") {
			continue
		}
		d := ev.Data
		if d.Flags&(oWronly|oRdwr|oCreat|oTrunc) == 0 || d.Pathname == "" {
			continue
		}
		p := d.Pathname
		if !path.IsAbs(p) {
			base := d.FdPath
			if base == "" {
				base = d.ContextData.Cwd
			}
			if base == "" {
				continue
			}
			p = path.Join(base, p)
		}
		p = path.Clean(p)
		if _, seen := out[p]; !seen {
			out[p] = fileWriter{pid: d.ContextData.ThreadGroupId, time: ev.Time}
		}
	}
	return out
}

// latestExecBefore is the command a pid was running when it wrote the file.
func latestExecBefore(commands []execCommand, pid int32, at string) *execCommand {
	var found *execCommand
	for i := range commands {
		c := &commands[i]
		if c.Pid != pid {
			continue
		}
		if ct, ok := parseTime(c.Time); ok {
			if wt, ok := parseTime(at); ok && ct.After(wt) {
				continue
			}
		}
		found = c
	}
	return found
}

func isBuildTool(c *execCommand) bool {
	if c == nil {
		return false
	}
	if buildToolBasenames[path.Base(c.Pathname)] {
		return true
	}
	for _, arg := range c.Argv {
		for _, marker := range buildToolScripts {
			if strings.Contains(arg, marker) {
				return true
			}
		}
	}
	return false
}

// classifyDropped names who wrote an executed file.
func classifyDropped(c execCommand, writers map[string]fileWriter, commands []execCommand, a attributor, binLinks map[string]bool) droppedExec {
	out := droppedExec{execCommand: c, FileOrigin: originUnknown}
	// npm links every declared bin into node_modules/.bin with symlink(2),
	// which no open() records. Running one is running the package's own
	// shipped file -- the bin probe does it on purpose -- not a drop.
	if binLinks[path.Base(c.Pathname)] && strings.Contains(c.Pathname, "/node_modules/.bin/") {
		out.FileOrigin = originInstaller
		return out
	}
	w, ok := writers[path.Clean(c.Pathname)]
	if !ok {
		return out
	}
	out.WriterPid = w.pid
	writer := latestExecBefore(commands, w.pid, w.time)
	if writer != nil {
		out.WriterExe = writer.Pathname
	}
	switch {
	case a.ownerFromProcess(w.pid) == ownerInstaller:
		out.FileOrigin = originInstaller
	case isBuildTool(writer):
		out.FileOrigin = originBuildTool
	case writer != nil && (downloaderBasenames[path.Base(writer.Pathname)] || (len(writer.Argv) > 0 && downloaderBasenames[path.Base(writer.Argv[0])])):
		out.FileOrigin = originDownloader
	}
	return out
}

var pipeToShellRe = []string{"| sh", "|sh", "| bash", "|bash", "| /bin/sh", "| /bin/bash"}

// pipesDownloadToShell matches `curl ... | sh` written as one shell command --
// the download never touches disk, so no writer exists to find.
func pipesDownloadToShell(c execCommand) bool {
	if !shellBasenames[path.Base(c.Pathname)] && !(len(c.Argv) > 0 && shellBasenames[path.Base(c.Argv[0])]) {
		return false
	}
	script := strings.Join(c.Argv, " ")
	if !strings.Contains(script, "curl") && !strings.Contains(script, "wget") {
		return false
	}
	for _, pipe := range pipeToShellRe {
		if strings.Contains(script, pipe) {
			return true
		}
	}
	return false
}

// declaredBinNames is every command name an installed package.json declares,
// which is exactly what npm links into node_modules/.bin. A string "bin"
// field is linked under the package's own name (its last segment when scoped).
func declaredBinNames(snapshot []packageSnapshotEntry) map[string]bool {
	names := map[string]bool{}
	for _, entry := range snapshot {
		if len(entry.Content) == 0 {
			continue
		}
		var m struct {
			Name string          `json:"name"`
			Bin  json.RawMessage `json:"bin"`
		}
		if json.Unmarshal(entry.Content, &m) != nil || len(m.Bin) == 0 {
			continue
		}
		var single string
		if json.Unmarshal(m.Bin, &single) == nil {
			if m.Name != "" {
				names[path.Base(m.Name)] = true
			}
			continue
		}
		var many map[string]string
		if json.Unmarshal(m.Bin, &many) == nil {
			for name := range many {
				names[name] = true
			}
		}
	}
	return names
}
