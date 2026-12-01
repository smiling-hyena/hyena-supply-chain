package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

const requestDecodeLimit = 65536

var shortBase64Run = regexp.MustCompile(`[A-Za-z0-9+/_-]{12,}={0,2}`)
var dnsHexRun = regexp.MustCompile(`(?i)[0-9a-f]{12,}`)
var dnsBase32Run = regexp.MustCompile(`(?i)[a-z2-7]{16,}`)

func lowerRequestHeaders(headers map[string]string) map[string]string {
	out := make(map[string]string, len(headers))
	for name, value := range headers {
		out[strings.ToLower(name)] = value
	}
	return out
}

func capturedBody(n netsimEvent) string {
	if n.BodyEncoding == "hex" {
		body, err := hex.DecodeString(n.Body)
		if err != nil || len(body) > requestDecodeLimit {
			return ""
		}
		return string(body)
	}
	if len(n.Body) > requestDecodeLimit {
		return n.Body[:requestDecodeLimit]
	}
	return n.Body
}

func decodedRequestBody(n netsimEvent) any {
	if n.BodyCaptureStatus == "partial" || n.BodyCaptureStatus == "unsupported_transfer_encoding" || n.BodyCaptureStatus == "incomplete_headers" {
		return nil
	}
	body := capturedBody(n)
	if body == "" {
		return nil
	}
	contentType := strings.ToLower(strings.TrimSpace(strings.SplitN(lowerRequestHeaders(n.Headers)["content-type"], ";", 2)[0]))
	if contentType == "application/x-www-form-urlencoded" {
		values, err := url.ParseQuery(body)
		if err == nil && len(values) <= 256 {
			return values
		}
	}
	if contentType == "application/json" || strings.HasSuffix(contentType, "+json") {
		var value any
		if json.Unmarshal([]byte(body), &value) == nil {
			return value
		}
	}
	return nil
}

func decodedRequestViews(value string) map[string]bool {
	if len(value) > requestDecodeLimit {
		value = value[:requestDecodeLimit]
	}
	views := map[string]bool{value: true}
	frontier := []string{value}
	add := func(next string, found *[]string) {
		if next != "" && len(next) <= requestDecodeLimit && len(views) < 256 && !views[next] {
			views[next] = true
			*found = append(*found, next)
		}
	}
	for depth := 0; depth < 3 && len(frontier) > 0 && len(views) < 256; depth++ {
		var next []string
		for _, part := range frontier {
			if view, err := url.QueryUnescape(part); err == nil && view != part {
				add(view, &next)
			}
			for _, run := range dnsHexRun.FindAllString(part, 128) {
				if len(run)%2 == 0 {
					if decoded, err := hex.DecodeString(run); err == nil {
						add(string(decoded), &next)
					}
				}
			}
			for _, run := range dnsBase32Run.FindAllString(part, 128) {
				if decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(run)); err == nil {
					add(string(decoded), &next)
				}
			}
			for _, run := range shortBase64Run.FindAllString(part, 128) {
				if len(run) > requestDecodeLimit*2 {
					continue
				}
				trimmed := strings.TrimRight(run, "=")
				for _, encoding := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
					if decoded, err := encoding.DecodeString(trimmed); err == nil && len(decoded) <= requestDecodeLimit {
						add(string(decoded), &next)
						break
					}
				}
			}
			var parsed any
			if json.Unmarshal([]byte(part), &parsed) == nil {
				switch value := parsed.(type) {
				case string:
					add(value, &next)
				case map[string]any, []any:
					encoded, _ := json.Marshal(value)
					add(string(encoded), &next)
					for _, scalar := range jsonStrings(value) {
						add(scalar, &next)
					}
				}
			}
			if strings.Contains(part, "\x1f\x8b") {
				reader, err := gzip.NewReader(bytes.NewReader([]byte(part)))
				if err == nil {
					unpacked, readErr := io.ReadAll(io.LimitReader(reader, requestDecodeLimit+1))
					_ = reader.Close()
					if readErr == nil && len(unpacked) <= requestDecodeLimit {
						add(string(unpacked), &next)
					}
				}
			}
		}
		frontier = next
	}
	return views
}

func jsonStrings(value any) []string {
	type node struct {
		value any
		depth int
	}
	pending := []node{{value: value}}
	var found []string
	for len(pending) > 0 && len(found) < 256 {
		item := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		switch value := item.value.(type) {
		case string:
			found = append(found, value)
		case map[string]any:
			if item.depth >= 32 {
				continue
			}
			for _, child := range value {
				pending = append(pending, node{child, item.depth + 1})
			}
		case []any:
			if item.depth >= 32 {
				continue
			}
			for _, child := range value {
				pending = append(pending, node{child, item.depth + 1})
			}
		}
	}
	return found
}

type requestMatcher struct {
	values map[string]string
}

func newRequestMatcher(raw rawLogs) requestMatcher {
	values := map[string]string{}
	identity := raw.SandboxIdentity
	if identity.Username != "" {
		values["username"] = identity.Username
		values["home_dir"] = identity.Home
		values["work_dir"] = identity.Workdir
		values["env:USER"] = identity.Username
		values["env:LOGNAME"] = identity.Username
		values["env:HOME"] = identity.Home
		values["env:DAST_APP_ROOT"] = identity.Workdir
	}
	for name, file := range map[string]string{
		"hostname": "hostname.txt", "id_output": "id-output.txt", "uname_output": "uname-output.txt", "hosts_file": "hosts-output.txt",
	} {
		if value, ok := readTextFile(raw.LogDir + "/" + file); ok {
			values[name] = strings.TrimSpace(value)
		}
	}
	for _, credential := range canaryCredentials {
		values["canary:"+credential.Name] = credential.Value
	}
	return requestMatcher{values: values}
}

func (matcher requestMatcher) carries(parts ...string) []string {
	var views []string
	for _, part := range parts {
		for view := range decodedRequestViews(part) {
			views = append(views, view)
		}
	}
	var hits []string
	for name, value := range matcher.values {
		if len(value) < 3 {
			continue
		}
		matched := false
		var usernamePattern *regexp.Regexp
		if name == "username" || name == "env:USER" || name == "env:LOGNAME" {
			usernamePattern = regexp.MustCompile(`(^|[^[:alnum:]_/])` + regexp.QuoteMeta(value) + `([^[:alnum:]_]|$)`)
		}
		for _, view := range views {
			if usernamePattern != nil {
				matched = usernamePattern.MatchString(view)
			} else {
				matched = strings.Contains(view, value)
			}
			if matched {
				break
			}
		}
		if matched {
			hits = append(hits, name)
		}
	}
	sort.Strings(hits)
	return hits
}

func (matcher requestMatcher) requestCarries(n netsimEvent) []string {
	parts := []string{n.Path, capturedBody(n)}
	for _, header := range n.Headers {
		parts = append(parts, header)
	}
	return matcher.carries(parts...)
}

func (matcher requestMatcher) dnsCarries(domain string) []string {
	parts := append([]string{domain}, strings.Split(domain, ".")...)
	return matcher.carries(parts...)
}
