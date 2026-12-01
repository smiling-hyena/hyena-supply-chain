package main

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

// The extractor can only recognize values the image actually plants.
func TestCanariesMatchDockerfile(t *testing.T) {
	b, err := os.ReadFile("../../sandbox/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	dockerfile := string(b)
	for _, c := range canaryCredentials {
		if !strings.Contains(dockerfile, c.Name+"="+c.Value) {
			t.Errorf("Dockerfile does not set %s to the extractor's canary value", c.Name)
		}
	}
	entrypoint, err := os.ReadFile("../../sandbox/entrypoint.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"} {
		for _, c := range canaryCredentials {
			if c.Name == name && !strings.Contains(string(entrypoint), c.Value) {
				t.Errorf("entrypoint.sh's credentials file does not carry %s", name)
			}
		}
	}
}

func canaryValue(name string) string {
	for _, c := range canaryCredentials {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

func TestCanaryHitsSeparateOwnServiceFromThirdParty(t *testing.T) {
	key := canaryValue("OPENAI_API_KEY")
	own := netsimEvent{SNI: "api.openai.com", Path: "/v1/chat/completions",
		Headers: map[string]string{"Authorization": "Bearer " + key}, Body: `{"model":"x","api_key":"redacted"}`}
	hits := canaryHits(own)
	if len(hits) != 1 || !hits[0].OwnService || hits[0].Location != "header:authorization" {
		t.Fatalf("own service hits = %+v", hits)
	}

	env := `{"OPENAI_API_KEY":"` + key + `","HOME":"/home/dev"}`
	exfil := netsimEvent{SNI: "collector.example", Path: "/c?d=" + base64.StdEncoding.EncodeToString([]byte(env))}
	hits = canaryHits(exfil)
	if len(hits) != 1 || hits[0].OwnService || hits[0].Location != "path decoded" {
		t.Fatalf("third-party hits = %+v", hits)
	}
	if !hasThirdPartyCanary(hits) {
		t.Fatal("must be a third-party transmission")
	}
}

// A body that only names a secret field is what every API client sends. It
// is not a canary hit and not a value pattern.
func TestFieldNamesAreNotValues(t *testing.T) {
	n := netsimEvent{SNI: "api.example.com", Body: `{"token":"abc","api_key":"xyz","env":{"NODE_ENV":"production"}}`}
	if hits := canaryHits(n); len(hits) != 0 {
		t.Fatalf("canary hits = %+v", hits)
	}
	if v := valuePatternHits(exfilPatternHits(n)); len(v) != 0 {
		t.Fatalf("value pattern hits = %v", v)
	}
	if v := valuePatternHits(exfilPatternHits(netsimEvent{Body: "_authToken=abc"})); len(v) != 0 {
		t.Fatalf("npmrc field name must not be a value hit: %v", v)
	}
	if v := valuePatternHits(exfilPatternHits(netsimEvent{Body: "root:x:0:0:root:/root:/bin/bash"})); len(v) != 1 {
		t.Fatalf("/etc/passwd content is a value hit: %v", v)
	}
}

func TestHostMatchesSubdomainsOnly(t *testing.T) {
	if !hostMatches("s3.us-east-1.amazonaws.com", []string{"amazonaws.com"}) {
		t.Fatal("subdomain")
	}
	if hostMatches("amazonaws.com.evil.example", []string{"amazonaws.com"}) {
		t.Fatal("a suffix inside another domain is not the service")
	}
	if hostMatches("notamazonaws.com", []string{"amazonaws.com"}) {
		t.Fatal("label boundary")
	}
}
