package main

import "testing"

func boolPtr(b bool) *bool { return &b }

// A decode and an eval in the same process a moment apart are only a chain
// when the eval ran what the decode produced.
func TestDecodeThenExecNeedsContentLink(t *testing.T) {
	origin := strPtr("/app/node_modules/@scope/pkg/index.js")
	raw := attributionFixture()
	raw.CodeExec = []hookEvent{
		{Time: "2026-09-27T01:00:00.000Z", Pid: 12, Type: "base64_decode", Seq: 1, OriginFile: origin},
		{Time: "2026-09-27T01:00:00.100Z", Pid: 12, Type: "eval", DecodedMatchSeq: intPtr(1), ShippedLiteral: boolPtr(false), OriginFile: origin},
		{Time: "2026-09-27T01:00:00.200Z", Pid: 12, Type: "base64_decode", Seq: 2, OriginFile: origin},
		{Time: "2026-09-27T01:00:00.300Z", Pid: 12, Type: "function_ctor", ShippedLiteral: boolPtr(false), OriginFile: origin},
	}
	c := buildCodeSignals(raw)
	if len(c.Base64DecodeThenExec) != 1 || c.Base64DecodeThenExec[0].DecodeEvent.Seq != 1 || !c.Base64DecodeThenExec[0].ContentLinked {
		t.Fatalf("linked chains = %+v", c.Base64DecodeThenExec)
	}
	// decode 1 -> function_ctor, decode 2 -> function_ctor: timing only.
	if len(c.Base64DecodeNearExec) != 2 {
		t.Fatalf("near pairs = %d, want 2", len(c.Base64DecodeNearExec))
	}
}

// Logs from before hook.cjs recorded provenance carry no link at all, so
// every pair they produce is timing only.
func TestLegacyDecodeLogsNeverFormAChain(t *testing.T) {
	raw := attributionFixture()
	raw.CodeExec = []hookEvent{
		{Time: "2026-09-27T01:00:00.000Z", Pid: 12, Type: "base64_decode"},
		{Time: "2026-09-27T01:00:00.100Z", Pid: 12, Type: "eval"},
	}
	c := buildCodeSignals(raw)
	if len(c.Base64DecodeThenExec) != 0 || len(c.Base64DecodeNearExec) != 1 {
		t.Fatalf("chains=%d near=%d, want 0 and 1", len(c.Base64DecodeThenExec), len(c.Base64DecodeNearExec))
	}
}

func TestShippedLiteralExecIsNotAnEvalCall(t *testing.T) {
	origin := strPtr("/app/node_modules/@scope/pkg/index.js")
	raw := attributionFixture()
	raw.CodeExec = []hookEvent{
		{Time: attrStamp, Pid: 12, Type: "function_ctor", ShippedLiteral: boolPtr(true), OriginFile: origin},
		{Time: attrStamp, Pid: 12, Type: "eval", ShippedLiteral: boolPtr(false), OriginFile: origin},
	}
	c := buildCodeSignals(raw)
	if len(c.FunctionCtorCalls) != 0 || len(c.EvalCalls) != 1 || len(c.ShippedLiteralExecs) != 1 {
		t.Fatalf("ctor=%d eval=%d shipped=%d", len(c.FunctionCtorCalls), len(c.EvalCalls), len(c.ShippedLiteralExecs))
	}
}
