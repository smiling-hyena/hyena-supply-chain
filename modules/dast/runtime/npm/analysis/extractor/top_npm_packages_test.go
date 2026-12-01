package main

import (
	"sort"
	"strings"
	"testing"
)

func TestTopNpmPackagesIntegrity(t *testing.T) {
	if len(topNpmPackages) != 1000 {
		t.Fatalf("got %d seed packages, want 1000", len(topNpmPackages))
	}
	if !sort.StringsAreSorted(topNpmPackages) {
		t.Error("seed packages must be sorted for deterministic tie-breaking")
	}
	seen := make(map[string]bool, len(topNpmPackages))
	for _, name := range topNpmPackages {
		if name == "" || strings.TrimSpace(name) != name {
			t.Errorf("empty or untrimmed seed package: %q", name)
		}
		if seen[name] {
			t.Errorf("duplicate seed package: %q", name)
		}
		seen[name] = true
	}
}

func TestTopNpmPackagesExactMatches(t *testing.T) {
	// Nearby seeds can appear before an exact match; none may flag the seed itself.
	for _, name := range topNpmPackages {
		if got := checkTyposquat(name); got != (typosquatResult{}) {
			t.Errorf("checkTyposquat(%q) = %+v, want empty result", name, got)
		}
	}
}

func TestCheckTyposquatExpandedSeeds(t *testing.T) {
	for _, tc := range []struct {
		name, closest string
	}{
		{"zodd", "zod"},
		{"@types/nodde", "@types/node"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := typosquatResult{Suspected: true, ClosestMatch: tc.closest, Distance: 1}
			if got := checkTyposquat(tc.name); got != want {
				t.Errorf("checkTyposquat(%q) = %+v, want %+v", tc.name, got, want)
			}
		})
	}
}

func TestCheckTyposquatDistanceAndTieRules(t *testing.T) {
	original := topNpmPackages
	t.Cleanup(func() { topNpmPackages = original })
	// Keep this test serial: the fixture replaces the package-level seed list.
	topNpmPackages = []string{"@scope/widget", "abcdef", "abcdeg"}
	for _, tc := range []struct {
		name string
		want typosquatResult
	}{
		{"abcdeg", typosquatResult{}},
		{"abcdefx", typosquatResult{Suspected: true, ClosestMatch: "abcdef", Distance: 1}},
		{"abcdefxy", typosquatResult{Suspected: true, ClosestMatch: "abcdef", Distance: 2}},
		{"abcdefxyz", typosquatResult{}},
		{"abcdeh", typosquatResult{Suspected: true, ClosestMatch: "abcdef", Distance: 1}},
		{"@scop/widget", typosquatResult{Suspected: true, ClosestMatch: "@scope/widget", Distance: 1}},
		{"@scope/widge", typosquatResult{Suspected: true, ClosestMatch: "@scope/widget", Distance: 1}},
		{"widget", typosquatResult{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := checkTyposquat(tc.name); got != tc.want {
				t.Errorf("checkTyposquat(%q) = %+v, want %+v", tc.name, got, tc.want)
			}
		})
	}
}
