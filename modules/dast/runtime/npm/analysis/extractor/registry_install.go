package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// How the sandbox installed the package, and what the registry front served.
//
// With a relay route, entrypoint.sh runs `npm install` against a front on the
// run's gateway (collectors/registry-front.py), and npm installs the package's
// dependency tree too. When that install cannot get or build a dependency, npm
// rolls the whole tree back and the entrypoint installs the package alone, the
// offline way. A run like that ran the package without its dependencies -- the
// same blind spot the offline install always had -- and must say so, even when
// the offline install then succeeded.

// registryFallbackMarker is the line entrypoint.sh prints before the offline
// install that follows a failed registry install.
const registryFallbackMarker = "hyena-dast: registry install failed"

type registryFront struct {
	Requests int `json:"requests"`
	Served   int `json:"served"`
	Refused  int `json:"refused"`
	// Up to maxRefusedPaths of what was refused, with the relay's reason.
	RefusedRequests []refusedRegistryRequest `json:"refused_requests,omitempty"`
}

type refusedRegistryRequest struct {
	Path   string `json:"path"`
	Status int    `json:"status"`
	Reason string `json:"reason,omitempty"`
}

type installMode struct {
	// registry | offline | registry_fallback
	Mode          string         `json:"mode"`
	NpmExitCode   string         `json:"npm_exit_code,omitempty"`
	NpmErrorCode  string         `json:"npm_error_code,omitempty"`
	NpmErrorPath  string         `json:"npm_error_path,omitempty"`
	RegistryFront *registryFront `json:"registry_front,omitempty"`
}

const maxRefusedPaths = 20

// loadInstallMode is nil for a run from before install-mode.json existed.
func loadInstallMode(logDir string) *installMode {
	mode, ok := readJSONFile[installMode](filepath.Join(logDir, "install-mode.json"))
	if !ok || mode.Mode == "" {
		return nil
	}
	mode.RegistryFront = loadRegistryFront(filepath.Join(logDir, "registry-front.jsonl"))
	return &mode
}

func loadRegistryFront(path string) *registryFront {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	front := &registryFront{}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		var line struct {
			Event  string `json:"event"`
			Path   string `json:"path"`
			Status int    `json:"status"`
			Reason string `json:"reason"`
			Error  string `json:"error"`
		}
		if json.Unmarshal(scanner.Bytes(), &line) != nil || line.Event != "" || line.Status == 0 {
			continue
		}
		front.Requests++
		if line.Status < 400 {
			front.Served++
			continue
		}
		front.Refused++
		if len(front.RefusedRequests) < maxRefusedPaths {
			reason := line.Reason
			if reason == "" {
				reason = line.Error
			}
			front.RefusedRequests = append(front.RefusedRequests, refusedRegistryRequest{Path: line.Path, Status: line.Status, Reason: reason})
		}
	}
	return front
}

// offlineInstallLog is the part of package.log the exit code describes: after
// a fallback, only what followed the marker. npm's error block above it is the
// dependency failure install-mode.json already records.
func offlineInstallLog(log string) string {
	if i := strings.LastIndex(log, registryFallbackMarker); i >= 0 {
		if j := strings.IndexByte(log[i:], '\n'); j >= 0 {
			return log[i+j+1:]
		}
		return ""
	}
	return log
}
