// extractor reads the raw artifacts one dast-npm run produces under
// logs/<run-id>/ and derives the signal-extraction layer described in the
// project's design notes: process/filesystem/network/env/code/timing/evasion
// signal files, a unified events.jsonl timeline, and summary.json.
//
// Deliberately NOT a verdict engine -- every signal here is a *fact* observed
// in the raw logs (a call happened, a path was touched, an entropy value was
// computed), never a "malicious/benign" judgment. See README.md.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: extractor <run-log-dir>")
		os.Exit(2)
	}
	logDir := os.Args[1]
	if st, err := os.Stat(logDir); err != nil || !st.IsDir() {
		fmt.Fprintf(os.Stderr, "extractor: %s is not a directory\n", logDir)
		os.Exit(2)
	}

	raw := loadRawLogs(logDir)
	events := buildEvents(raw)

	signalsDir := filepath.Join(logDir, "signals")
	if err := os.MkdirAll(signalsDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "extractor: creating %s: %v\n", signalsDir, err)
		os.Exit(1)
	}

	process := buildProcessSignals(raw, events)
	filesystem := buildFilesystemSignals(raw)
	network := buildNetworkSignals(raw)
	env := buildEnvSignals(raw, events)
	code := buildCodeSignals(raw)
	timing := buildTimingSignals(raw)
	evasion := buildEvasionSignals(raw, events)
	// Registry lookups only run for a registry package spec. This repository hands
	// run.sh a local sample path (/samples/<file>), so the context records
	// "unavailable" and nothing leaves the VM -- which is also what a VM with egress
	// denied would produce anyway.
	reputation := buildReputationContext(raw)
	// Chain verification needs the raw connect() targets (network) and the
	// execve parentage (process), so correlations are built after both.
	correlations := buildCorrelations(events, network, process)
	attributeRequests(events, raw, network, process)

	outputs := map[string]any{
		"process_signals.json":    process,
		"filesystem_signals.json": filesystem,
		"network_signals.json":    network,
		"env_signals.json":        env,
		"code_signals.json":       code,
		"timing_signals.json":     timing,
		"evasion_signals.json":    evasion,
		"reputation_context.json": reputation,
		"correlations.json":       correlations,
	}
	for name, v := range outputs {
		// Apply the same stage policy to every timestamped signal, including nested evidence.
		b, err := json.Marshal(v)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		var labeled any
		decoder := json.NewDecoder(bytes.NewReader(b))
		decoder.UseNumber()
		if err := decoder.Decode(&labeled); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		labelSignalTimes(labeled, buildStageResolver(raw.Stages))
		if err := writeJSON(filepath.Join(signalsDir, name), labeled); err != nil {
			fmt.Fprintf(os.Stderr, "extractor: writing %s: %v\n", name, err)
			os.Exit(1)
		}
	}

	fullEvents := withConnectEvents(events, network)
	summary := buildSummary(logDir, raw, process, filesystem, network, env, code, timing, evasion, reputation, correlations)
	summary.EventFirstAt, summary.EventLastAt = eventTimeBounds(fullEvents)
	publishedEvents, aggregated := compactOrdinaryDependencyRequires(fullEvents)
	summary.DependencyRequires = aggregated
	if err := writeEventsJSONL(filepath.Join(signalsDir, "events.jsonl"), publishedEvents); err != nil {
		fmt.Fprintf(os.Stderr, "extractor: writing events.jsonl: %v\n", err)
		os.Exit(1)
	}

	if err := writeJSON(filepath.Join(signalsDir, "summary.json"), summary); err != nil {
		fmt.Fprintf(os.Stderr, "extractor: writing summary.json: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("[+] signals written to %s\n", signalsDir)
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}
