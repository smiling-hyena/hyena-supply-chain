package main

import (
	"net"
	"strings"
)

// Where an address points, independent of whether the sandbox intercepted it.
//
// Loopback health checks, link-local cloud-metadata probes and LAN defaults
// must not be reported next to real outbound destinations as "external". Only a public address can
// carry data off the machine to a third party; the rest are separated here so
// the summary's external destinations mean what they say.
const (
	scopeLoopback  = "loopback"
	scopePrivate   = "private"
	scopeLinkLocal = "link_local"
	scopeMetadata  = "metadata"
	scopePublic    = "public"
)

// Cloud instance-metadata endpoints. Reading one is how an SDK discovers its
// region or role, and also how a payload steals instance credentials, so it
// is neither dropped nor treated as an exfiltration target: it gets its own
// count and a chain when a public transmission follows (signals_correlations.go).
var metadataIPs = map[string]bool{
	"169.254.169.254": true, // AWS, GCP, Azure, OpenStack
	"169.254.170.2":   true, // AWS ECS task metadata
	"100.100.100.200": true, // Alibaba Cloud
	"fd00:ec2::254":   true, // AWS IPv6
}

var metadataHosts = map[string]bool{
	"metadata.google.internal": true, "metadata": true, "metadata.azure.com": true,
	"instance-data": true, "instance-data.ec2.internal": true,
}

var privateHostSuffixes = []string{".local", ".internal", ".lan", ".home.arpa", ".localdomain"}

// addressScope classifies a hostname or IP literal, with or without a port.
func addressScope(value string) string {
	host := strings.ToLower(strings.TrimSpace(value))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if ip := net.ParseIP(host); ip != nil {
		switch {
		case metadataIPs[ip.String()]:
			return scopeMetadata
		case ip.IsLoopback() || ip.IsUnspecified():
			return scopeLoopback
		case ip.IsLinkLocalUnicast():
			return scopeLinkLocal
		case ip.IsPrivate():
			return scopePrivate
		}
		return scopePublic
	}
	switch {
	case metadataHosts[host]:
		return scopeMetadata
	case host == "localhost" || strings.HasSuffix(host, ".localhost"):
		return scopeLoopback
	}
	for _, suffix := range privateHostSuffixes {
		if strings.HasSuffix(host, suffix) {
			return scopePrivate
		}
	}
	return scopePublic
}
