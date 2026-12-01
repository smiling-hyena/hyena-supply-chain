package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

const _reputationHTTPTimeout = 5 * time.Second

var reputationHTTPClient = &http.Client{Timeout: _reputationHTTPTimeout}

type registryMeta struct {
	Name             string  `json:"name,omitempty"`
	LatestVersion    string  `json:"latest_version,omitempty"`
	AnalyzedVersion  string  `json:"analyzed_version,omitempty"`
	Description      string  `json:"description,omitempty"`
	Maintainers      []string `json:"maintainers,omitempty"`
	DaysSincePublish *float64 `json:"days_since_publish,omitempty"`
	Status           string  `json:"status"`
	Reason           string  `json:"reason,omitempty"`
}

type downloadStats struct {
	LastWeek int    `json:"last_week,omitempty"`
	Status   string `json:"status"`
	Reason   string `json:"reason,omitempty"`
}

type typosquatResult struct {
	Suspected    bool   `json:"suspected"`
	ClosestMatch string `json:"closest_match,omitempty"`
	Distance     int    `json:"distance,omitempty"`
}

type reputationContext struct {
	Registry      registryMeta    `json:"registry"`
	DownloadStats downloadStats   `json:"download_stats"`
	Typosquat     typosquatResult `json:"typosquat"`
}

// packageNameFromSpec extracts a bare registry package name out of run.sh's
// PKG argument ("lodash", "left-pad@1.3.0", "@scope/name@2.0.0"), or reports
// it's not a registry spec at all (a local sample path, "/samples/x.tgz" --
// see run.sh's usage comment) -- reputation lookups don't apply to those.
func packageNameFromSpec(spec string) (name string, ok bool) {
	spec = strings.TrimSpace(spec)
	if spec == "" || strings.HasPrefix(spec, "/") || strings.HasPrefix(spec, ".") {
		return "", false
	}
	if strings.HasPrefix(spec, "@") {
		rest := spec[1:]
		if i := strings.Index(rest, "@"); i >= 0 {
			return spec[:i+1], true
		}
		return spec, true
	}
	if i := strings.Index(spec, "@"); i > 0 {
		return spec[:i], true
	}
	return spec, true
}

func registryEncodedPath(name string) string {
	return strings.ReplaceAll(name, "/", "%2f")
}

func httpGetJSON[T any](url string) (T, error) {
	var out T
	resp, err := reputationHTTPClient.Get(url)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return out, &httpStatusError{resp.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return out, err
	}
	return out, nil
}

type httpStatusError struct{ code int }

func (e *httpStatusError) Error() string { return http.StatusText(e.code) }

type npmRegistryResponse struct {
	Name     string `json:"name"`
	DistTags struct {
		Latest string `json:"latest"`
	} `json:"dist-tags"`
	Description string            `json:"description"`
	Time        map[string]string `json:"time"`
	Maintainers []struct {
		Name string `json:"name"`
	} `json:"maintainers"`
}

func fetchRegistryMeta(name, analyzedVersion string) registryMeta {
	data, err := httpGetJSON[npmRegistryResponse]("https://registry.npmjs.org/" + registryEncodedPath(name))
	if err != nil {
		return registryMeta{Status: "unavailable", Reason: err.Error()}
	}
	m := registryMeta{
		Name: data.Name, LatestVersion: data.DistTags.Latest, AnalyzedVersion: analyzedVersion,
		Description: data.Description, Status: "success",
	}
	for _, mt := range data.Maintainers {
		if mt.Name != "" {
			m.Maintainers = append(m.Maintainers, mt.Name)
		}
	}
	publishedAt := data.Time[analyzedVersion]
	if publishedAt == "" {
		publishedAt = data.Time["created"]
	}
	if t, ok := parseTime(publishedAt); ok {
		days := time.Since(t).Hours() / 24
		days = float64(int(days*10+0.5)) / 10
		m.DaysSincePublish = &days
	}
	return m
}

type npmDownloadsResponse struct {
	Downloads int `json:"downloads"`
}

func fetchDownloadStats(name string) downloadStats {
	data, err := httpGetJSON[npmDownloadsResponse]("https://api.npmjs.org/downloads/point/last-week/" + registryEncodedPath(name))
	if err != nil {
		return downloadStats{Status: "unavailable", Reason: err.Error()}
	}
	return downloadStats{LastWeek: data.Downloads, Status: "success"}
}

// levenshtein is the same simple edit-distance metric PyPI's
// registry._levenshtein uses for its typosquat check (see
// PyPI/backend/app/test_smoke.py's test_levenshtein_typosquat_distance).
func levenshtein(a, b string) int {
	if a == b {
		return 0
	}
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	curr := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		curr[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			del := prev[j] + 1
			ins := curr[j-1] + 1
			sub := prev[j-1] + cost
			m := del
			if ins < m {
				m = ins
			}
			if sub < m {
				m = sub
			}
			curr[j] = m
		}
		prev, curr = curr, prev
	}
	return prev[len(rb)]
}

func checkTyposquat(name string) typosquatResult {
	best := typosquatResult{}
	bestDist := -1
	for _, top := range topNpmPackages {
		if top == name {
			return typosquatResult{} // exact match against the seed list -- not a squat of itself
		}
		d := levenshtein(name, top)
		if bestDist == -1 || d < bestDist {
			bestDist = d
			best = typosquatResult{ClosestMatch: top, Distance: d}
		}
	}
	// A 1-2 edit distance from a well-known name, on a name that isn't itself
	// well-known, is the classic typosquat shape (e.g. "lodahs" vs "lodash").
	best.Suspected = bestDist >= 1 && bestDist <= 2
	if !best.Suspected {
		return typosquatResult{}
	}
	return best
}

func buildReputationContext(raw rawLogs) reputationContext {
	name, ok := packageNameFromSpec(raw.PackageSpec)
	if !ok {
		reason := "not a registry package spec (local sample path)"
		return reputationContext{
			Registry:      registryMeta{Status: "unavailable", Reason: reason},
			DownloadStats: downloadStats{Status: "unavailable", Reason: reason},
		}
	}
	analyzedVersion := ""
	if i := strings.LastIndex(raw.PackageSpec, "@"); i > 0 {
		analyzedVersion = raw.PackageSpec[i+1:]
	}
	return reputationContext{
		Registry:      fetchRegistryMeta(name, analyzedVersion),
		DownloadStats: fetchDownloadStats(name),
		Typosquat:     checkTyposquat(name),
	}
}
