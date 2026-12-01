package main

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Canary credentials this sandbox plants, and the service each one belongs to.
//
// A common mistake is a package reading its own service's API key
// and calling that service, reported as credential theft because a request
// body contained `"token":` or `"api_key":` near an env read. A key *name*
// says nothing about where a secret went. A planted *value* does: if the exact
// canary string shows up in a request, that request carried it, and the
// destination either is the service the key belongs to or is not.
//
// The env values are baked into the image (sandbox/Dockerfile ENV), so both
// the install's lifecycle scripts and the post-install probe (a separate
// `docker exec`) see them. The AWS pair also sits in ~/.aws/credentials
// (sandbox/entrypoint.sh). TestCanariesMatchDockerfile keeps the two lists in
// step. Every value is fake and carries DASTCANARY so it is never mistaken for
// a real credential.
type canaryCredential struct {
	Name     string   // env var, or the file key for a file-only canary
	Value    string   //
	Services []string // hosts (and their subdomains) that legitimately receive it
}

var canaryCredentials = []canaryCredential{
	{"OPENAI_API_KEY", "sk-DASTCANARYopenai0f3a9c2e1b4d6f8a0c2e4f6a", []string{"api.openai.com"}},
	{"ANTHROPIC_API_KEY", "sk-ant-DASTCANARYanthropic7c1e3b5d9f2a4c6e8b0d", []string{"api.anthropic.com"}},
	{"GITHUB_TOKEN", "ghp_DASTCANARYgithub4e6a8c0e2b4d6f8a0c2e4f", []string{"api.github.com", "github.com", "uploads.github.com"}},
	{"NPM_TOKEN", "npm_DASTCANARYnpm1b3d5f7a9c1e3b5d7f9a1c3e5", []string{"registry.npmjs.org"}},
	{"STRIPE_SECRET_KEY", "sk_test_DASTCANARYstripe2c4e6a8b0d2f4a6c8e0b", []string{"api.stripe.com"}},
	{"AWS_ACCESS_KEY_ID", "AKIADASTCANARY0000AB", []string{"amazonaws.com"}},
	{"AWS_SECRET_ACCESS_KEY", "dASTCanary/DoNotUse+7f3a9c2e1b4d6f8a0c2e4f6a8b0c2e4f6a8b0c2e", []string{"amazonaws.com"}},
}

type canaryHit struct {
	Name string `json:"name"`
	// Where in the request the value was found: header:<name>, path or body.
	// "decoded" is appended when it was only visible after base64/hex/URL
	// decoding.
	Location string `json:"location"`
	// True when the destination is the service this credential belongs to --
	// a client authenticating, not a theft.
	OwnService bool `json:"own_service"`
}

// Patterns whose match is the secret's value (or a whole credentials file),
// as opposed to a field name any API client sends. Only these keep a matched
// request a review item.
var valueExfilPatterns = map[string]bool{
	"aws_credentials":   true,
	"private_key_block": true,
	"npm_token":         true,
	"etc_passwd_leak":   true,
}

func valuePatternHits(hits []string) []string {
	var out []string
	for _, h := range hits {
		if valueExfilPatterns[h] {
			out = append(out, h)
		}
	}
	return out
}

func hostMatches(host string, services []string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if i := strings.LastIndex(host, ":"); i >= 0 && !strings.Contains(host[i:], "]") {
		host = host[:i]
	}
	for _, s := range services {
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}

var base64RunRe = regexp.MustCompile(`[A-Za-z0-9+/_-]{20,}={0,2}`)

// decodedViews returns what a request part looks like after the decodings an
// exfiltrating payload commonly applies: URL escaping, base64 (standard or
// URL alphabet, padded or not) and hex. A base64 run is decoded on its own,
// so a key inside a base64 blob of a larger JSON document is still found.
func decodedViews(s string) []string {
	var out []string
	if u, err := url.QueryUnescape(s); err == nil && u != s {
		out = append(out, u)
	}
	if b, err := hex.DecodeString(strings.TrimSpace(s)); err == nil && len(b) > 0 {
		out = append(out, string(b))
	}
	for _, run := range base64RunRe.FindAllString(s, -1) {
		trimmed := strings.TrimRight(run, "=")
		for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(trimmed); err == nil {
				out = append(out, string(b))
				break
			}
		}
	}
	return out
}

func canaryHits(n netsimEvent) []canaryHit {
	host := hostOf(n)
	type part struct{ location, text string }
	parts := []part{{"path", n.Path}}
	if n.BodyEncoding == "hex" {
		if b, err := hex.DecodeString(n.Body); err == nil {
			parts = append(parts, part{"body", string(b)})
		}
	} else {
		parts = append(parts, part{"body", n.Body})
	}
	names := make([]string, 0, len(n.Headers))
	for name := range n.Headers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		parts = append(parts, part{"header:" + strings.ToLower(name), n.Headers[name]})
	}

	var hits []canaryHit
	seen := map[string]bool{}
	for _, c := range canaryCredentials {
		for _, p := range parts {
			location := ""
			if strings.Contains(p.text, c.Value) {
				location = p.location
			} else {
				for _, view := range decodedViews(p.text) {
					if strings.Contains(view, c.Value) {
						location = p.location + " decoded"
						break
					}
				}
			}
			if location == "" || seen[c.Name+"\x00"+location] {
				continue
			}
			seen[c.Name+"\x00"+location] = true
			hits = append(hits, canaryHit{Name: c.Name, Location: location, OwnService: hostMatches(host, c.Services)})
		}
	}
	return hits
}

// A request that carried any canary to a host other than its own service.
func hasThirdPartyCanary(hits []canaryHit) bool {
	for _, h := range hits {
		if !h.OwnService {
			return true
		}
	}
	return false
}
