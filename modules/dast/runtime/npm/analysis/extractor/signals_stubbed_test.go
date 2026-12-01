package main

import "testing"

// A require the sandbox answered with a stand-in (sandbox/stubs) is counted apart, so a reader knows
// what ran after it ran against the stand-in, not the library. A failed require is not one.
func TestStubbedRequiresAreCountedApart(t *testing.T) {
	origin := strPtr("/app/node_modules/@scope/pkg/index.js")
	raw := attributionFixture()
	raw.CodeExec = []hookEvent{
		{Time: attrStamp, Pid: 12, Type: "require", Specifier: "axios", Stubbed: true, OriginFile: origin},
		{Time: attrStamp, Pid: 12, Type: "require", Specifier: "lodash", OriginFile: origin},
		{Time: attrStamp, Pid: 12, Type: "require", Specifier: "missing-mod", OriginFile: origin},
		{Time: attrStamp, Pid: 12, Type: "require_error", Specifier: "missing-mod", ErrorCode: "MODULE_NOT_FOUND", OriginFile: origin},
	}
	c := buildCodeSignals(raw)
	if len(c.RequiresStubbed) != 1 || c.RequiresStubbed[0].Specifier != "axios" {
		t.Fatalf("stubbed=%+v", c.RequiresStubbed)
	}
	if len(c.RequiresFailed) != 1 {
		t.Fatalf("failed=%d", len(c.RequiresFailed))
	}
}
