package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestRequestCarriesUsesThisRunIdentityAndDecodedBody(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hostname.txt"), []byte("workstation\n"), 0600); err != nil {
		t.Fatal(err)
	}
	raw := rawLogs{LogDir: dir, SandboxIdentity: sandboxIdentity{Username: "runner", Home: "/home/runner", Workdir: "/project"}}
	matcher := newRequestMatcher(raw)
	encoded := base64.StdEncoding.EncodeToString([]byte(`{"host":"workstation","home":"/home/runner"}`))
	request := netsimEvent{Path: "/collect", Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, Body: "payload=" + encoded}
	if got := matcher.requestCarries(request); !slices.Equal(got, []string{"env:HOME", "home_dir", "hostname"}) {
		t.Fatalf("carries = %v", got)
	}
	form, ok := decodedRequestBody(request).(url.Values)
	if !ok || form.Get("payload") != encoded {
		t.Fatalf("body_decoded = %#v", decodedRequestBody(request))
	}
	if got := matcher.requestCarries(netsimEvent{Path: "/ok", Headers: map[string]string{"host": "github.com"}}); len(got) != 0 {
		t.Fatalf("unrelated request carries = %v", got)
	}
}

func TestDNSCarriesEncodedHostname(t *testing.T) {
	matcher := requestMatcher{values: map[string]string{"hostname": "workstation"}}
	label := base64.RawURLEncoding.EncodeToString([]byte("workstation"))
	if got := matcher.dnsCarries(label + ".example.test"); !slices.Equal(got, []string{"hostname"}) {
		t.Fatalf("carries = %v", got)
	}
}

func TestDNSCarriesCaseInsensitiveEncodings(t *testing.T) {
	matcher := requestMatcher{values: map[string]string{"hostname": "workstation"}}
	encoded := []string{
		hex.EncodeToString([]byte("host=workstation")),
		strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("host=workstation"))),
	}
	for _, label := range encoded {
		if got := matcher.dnsCarries(label + ".example.test"); !slices.Equal(got, []string{"hostname"}) {
			t.Fatalf("DNS label %s carries = %v", label, got)
		}
	}
}

func TestRequestCarriesObservedCommandOutputs(t *testing.T) {
	dir := t.TempDir()
	for name, value := range map[string]string{
		"id-output.txt":    "uid=1000(runner) gid=1000(runner)\n",
		"uname-output.txt": "Linux workstation 6.8.0 sandbox x86_64\n",
		"hosts-output.txt": "127.0.0.1 localhost\n10.0.0.2 workstation\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	matcher := newRequestMatcher(rawLogs{LogDir: dir})
	request := netsimEvent{Body: `{"id":"uid=1000(runner) gid=1000(runner)","uname":"Linux workstation 6.8.0 sandbox x86_64","hosts":"127.0.0.1 localhost\n10.0.0.2 workstation"}`, Headers: map[string]string{"content-type": "application/json"}}
	if got := matcher.requestCarries(request); !slices.Equal(got, []string{"hosts_file", "id_output", "uname_output"}) {
		t.Fatalf("carries = %v", got)
	}
}

func TestRequestCarriesGzipBase64(t *testing.T) {
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write([]byte(`{"host":"workstation"}`)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	matcher := requestMatcher{values: map[string]string{"hostname": "workstation"}}
	request := netsimEvent{Body: base64.StdEncoding.EncodeToString(compressed.Bytes())}
	if got := matcher.requestCarries(request); !slices.Equal(got, []string{"hostname"}) {
		t.Fatalf("gzip/base64 carries = %v", got)
	}
}

func TestDecodedRequestBodyPreservesJSONAndRejectsPartial(t *testing.T) {
	record := netsimEvent{Body: `{"x":"value"}`, Headers: map[string]string{"Content-Type": "application/json"}}
	decoded := decodedRequestBody(record)
	b, err := json.Marshal(decoded)
	if err != nil || string(b) != `{"x":"value"}` {
		t.Fatalf("decoded = %s, %v", b, err)
	}
	record.BodyCaptureStatus = "partial"
	if decodedRequestBody(record) != nil {
		t.Fatal("partial body must not be parsed")
	}
}

func TestSinkholeDoesNotClaimExecutableDownload(t *testing.T) {
	raw := rawLogs{Netsim: []netsimEvent{{Time: "2026-10-08T00:00:00Z", Method: "GET", Path: "/payload.sh"}}}
	requests := buildNetworkSignals(raw).SinkholedRequests
	if len(requests) != 1 || requests[0].DownloadsExecutable || requests[0].DownloadVerification != "sinkhole_non_executable_response" {
		t.Fatalf("sinkhole download evidence = %#v", requests)
	}
}
