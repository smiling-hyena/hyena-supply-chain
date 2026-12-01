package main

import "testing"

// The package's own os.hostname()/os.userInfo() calls are kept;
// the probe's and Node's own are not.
func TestHostInfoReadsKeepOnlyNonHarnessCallers(t *testing.T) {
	pkgFile := "/app/node_modules/recon/index.js"
	raw := rawLogs{EnvAccess: []hookEvent{
		{Type: "host_info", API: "os.hostname", CallerFile: pkgFile, OriginFile: strPtr(pkgFile)},
		{Type: "host_info", API: "os.userInfo", CallerFile: pkgFile, OriginFile: strPtr(pkgFile)},
		{Type: "host_info", API: "os.hostname", CallerFile: "/instrument/require-probe.js", OriginFile: strPtr("/instrument/require-probe.js")},
		{Type: "get", Key: "HOME", CallerFile: pkgFile, OriginFile: strPtr(pkgFile)},
	}}
	ev := buildEvasionSignals(raw, nil)
	if len(ev.HostInfoReads) != 2 {
		t.Fatalf("host_info_reads = %+v, want the package's two calls", ev.HostInfoReads)
	}
	for _, e := range ev.HostInfoReads {
		if e.CallerFile != pkgFile {
			t.Fatalf("harness call kept: %+v", e)
		}
	}
}
