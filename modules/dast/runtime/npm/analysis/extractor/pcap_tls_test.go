package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"sort"
	"testing"
)

// pcapWriter builds a minimal classic-pcap byte stream (global header +
// per-packet records) for test fixtures -- the inverse of iterPCAPFrames.
type pcapWriter struct {
	buf bytes.Buffer
}

func newPCAPWriter() *pcapWriter {
	w := &pcapWriter{}
	binary.Write(&w.buf, binary.LittleEndian, uint32(0xA1B2C3D4)) //nolint:errcheck
	binary.Write(&w.buf, binary.LittleEndian, uint16(2))          //nolint:errcheck // version major
	binary.Write(&w.buf, binary.LittleEndian, uint16(4))          //nolint:errcheck // version minor
	binary.Write(&w.buf, binary.LittleEndian, uint32(0))          //nolint:errcheck // thiszone
	binary.Write(&w.buf, binary.LittleEndian, uint32(0))          //nolint:errcheck // sigfigs
	binary.Write(&w.buf, binary.LittleEndian, uint32(65535))      //nolint:errcheck // snaplen
	binary.Write(&w.buf, binary.LittleEndian, uint32(1))          //nolint:errcheck // linktype (ethernet)
	return w
}

func (w *pcapWriter) addFrame(frame []byte) {
	binary.Write(&w.buf, binary.LittleEndian, uint32(0))          //nolint:errcheck // ts_sec
	binary.Write(&w.buf, binary.LittleEndian, uint32(0))          //nolint:errcheck // ts_usec
	binary.Write(&w.buf, binary.LittleEndian, uint32(len(frame))) //nolint:errcheck // incl_len
	binary.Write(&w.buf, binary.LittleEndian, uint32(len(frame))) //nolint:errcheck // orig_len
	w.buf.Write(frame)
}

func ethIPv4Frame(protocol byte, srcIP, dstIP [4]byte, l4 []byte) []byte {
	var f bytes.Buffer
	f.Write(make([]byte, 12)) // dst/src MAC, don't matter
	binary.Write(&f, binary.BigEndian, uint16(0x0800))
	ipHeader := make([]byte, 20)
	ipHeader[0] = 0x45 // version 4, IHL 5
	binary.BigEndian.PutUint16(ipHeader[2:4], uint16(20+len(l4)))
	ipHeader[9] = protocol
	copy(ipHeader[12:16], srcIP[:])
	copy(ipHeader[16:20], dstIP[:])
	f.Write(ipHeader)
	f.Write(l4)
	return f.Bytes()
}

func tcpSegment(srcPort, dstPort uint16, payload []byte) []byte {
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	tcp[12] = 5 << 4 // data offset = 5 words = 20 bytes, no options
	return append(tcp, payload...)
}

func udpSegment(srcPort, dstPort uint16, payload []byte) []byte {
	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(payload)))
	return append(udp, payload...)
}

// buildClientHello constructs a minimal-but-structurally-valid TLS
// ClientHello record carrying exactly one extension: server_name (SNI).
func buildClientHello(sni string) []byte {
	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})                   // client_version (TLS 1.2)
	body.Write(make([]byte, 32))                     // random
	body.WriteByte(0)                                // session_id_len = 0
	binary.Write(&body, binary.BigEndian, uint16(2)) //nolint:errcheck // cipher_suites_len
	body.Write([]byte{0x00, 0x2f})                   // one cipher suite
	body.WriteByte(1)                                // compression_methods_len
	body.WriteByte(0)                                // null compression

	var sniExt bytes.Buffer
	binary.Write(&sniExt, binary.BigEndian, uint16(len(sni)+3)) //nolint:errcheck // server_name_list_len
	sniExt.WriteByte(0)                                         // name_type = host_name
	binary.Write(&sniExt, binary.BigEndian, uint16(len(sni)))   //nolint:errcheck
	sniExt.WriteString(sni)

	var extensions bytes.Buffer
	binary.Write(&extensions, binary.BigEndian, uint16(0x0000))       //nolint:errcheck // ext_type = server_name
	binary.Write(&extensions, binary.BigEndian, uint16(sniExt.Len())) //nolint:errcheck
	extensions.Write(sniExt.Bytes())

	binary.Write(&body, binary.BigEndian, uint16(extensions.Len())) //nolint:errcheck // extensions_len
	body.Write(extensions.Bytes())

	var handshake bytes.Buffer
	handshake.WriteByte(0x01)        // handshake type = client_hello
	handshake.Write([]byte{0, 0, 0}) // 24-bit length placeholder, fixed below
	length := body.Len()
	handshake.Bytes()[1] = byte(length >> 16)
	handshake.Bytes()[2] = byte(length >> 8)
	handshake.Bytes()[3] = byte(length)
	handshake.Write(body.Bytes())

	var record bytes.Buffer
	record.WriteByte(0x16)                                           // content type = handshake
	record.Write([]byte{0x03, 0x03})                                 // record version
	binary.Write(&record, binary.BigEndian, uint16(handshake.Len())) //nolint:errcheck
	record.Write(handshake.Bytes())
	return record.Bytes()
}

func buildDNSResponse(name string, ip [4]byte) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], 0x1234) // transaction id
	binary.BigEndian.PutUint16(msg[2:4], 0x8180) // QR=1, RA, RD
	binary.BigEndian.PutUint16(msg[4:6], 1)      // qdcount
	binary.BigEndian.PutUint16(msg[6:8], 1)      // ancount

	for _, label := range splitDomain(name) {
		msg = append(msg, byte(len(label)))
		msg = append(msg, []byte(label)...)
	}
	msg = append(msg, 0)          // root label
	msg = append(msg, 0, 1, 0, 1) // qtype=A, qclass=IN

	// answer: name as a pointer to offset 12 (start of the question's name)
	msg = append(msg, 0xC0, 0x0C)
	msg = append(msg, 0, 1, 0, 1)  // type=A, class=IN
	msg = append(msg, 0, 0, 0, 60) // ttl
	msg = append(msg, 0, 4)        // rdlength=4
	msg = append(msg, ip[:]...)
	return msg
}

func splitDomain(name string) []string {
	var labels []string
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			labels = append(labels, name[start:i])
			start = i + 1
		}
	}
	return labels
}

func TestExtractSNIRecordsFindsServerNameInClientHello(t *testing.T) {
	frame := ethIPv4Frame(6, [4]byte{172, 30, 0, 3}, [4]byte{93, 184, 216, 34}, tcpSegment(51000, 443, buildClientHello("evil.example.com")))
	w := newPCAPWriter()
	w.addFrame(frame)
	frames := iterPCAPFrames(w.buf.Bytes())
	if len(frames) != 1 {
		t.Fatalf("iterPCAPFrames returned %d frames, want 1", len(frames))
	}
	records := extractSNIRecords(frames)
	if len(records) != 1 {
		t.Fatalf("extractSNIRecords returned %d records, want 1", len(records))
	}
	if records[0].SNI != "evil.example.com" || records[0].Dst != "93.184.216.34" || records[0].DstPort != 443 {
		t.Errorf("unexpected record: %+v", records[0])
	}
}

// The JSON key names are a cross-ecosystem contract, not a formatting choice:
// PyPI's pcap_tls.extract_sni_records fills the same network_signals.json array,
// and these structs shipped untagged long enough to put "SNI"/"Src"/"DstPort"
// into npm's output while PyPI wrote snake_case into its own. Pinning the key
// set here is what stops the two drifting apart again, since a missing tag is
// invisible in Go source review -- it just silently changes the output.
func TestSNIRecordJSONKeysMatchPyPI(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value any
		want  []string
	}{
		{"sniRecord", sniRecord{Src: "10.87.0.2", Dst: "10.87.0.1", SrcPort: 40000, DstPort: 443, SNI: "evil.example.com"}, []string{"dst", "dst_port", "sni", "src", "src_port"}},
		{"sniMismatch", sniMismatch{Src: "10.87.0.2", Dst: "6.6.6.6", SrcPort: 40000, DstPort: 443, SNI: "evil.example.com", ResolvedIPs: []string{"93.184.216.34"}}, []string{"dst", "dst_port", "resolved_ips", "sni", "src", "src_port"}},
	} {
		blob, err := json.Marshal(tc.value)
		if err != nil {
			t.Fatalf("%s: marshal: %v", tc.name, err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(blob, &decoded); err != nil {
			t.Fatalf("%s: unmarshal: %v", tc.name, err)
		}
		got := make([]string, 0, len(decoded))
		for k := range decoded {
			got = append(got, k)
		}
		sort.Strings(got)
		if len(got) != len(tc.want) {
			t.Fatalf("%s keys = %v, want %v", tc.name, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("%s keys = %v, want %v", tc.name, got, tc.want)
			}
		}
	}
}

func TestExtractSNIRecordsCarriesSourcePort(t *testing.T) {
	// Two connections to one host differ only by source port. Without it, a
	// reader cannot tell them from the same connection reported twice -- the
	// distinction PyPI's side relies on to deduplicate its `any`-interface
	// capture.
	w := newPCAPWriter()
	for _, srcPort := range []uint16{51000, 51001} {
		w.addFrame(ethIPv4Frame(6, [4]byte{172, 30, 0, 3}, [4]byte{93, 184, 216, 34}, tcpSegment(srcPort, 443, buildClientHello("evil.example.com"))))
	}
	records := extractSNIRecords(iterPCAPFrames(w.buf.Bytes()))
	if len(records) != 2 {
		t.Fatalf("extractSNIRecords returned %d records, want 2", len(records))
	}
	if records[0].SrcPort != 51000 || records[1].SrcPort != 51001 {
		t.Errorf("source ports = %d, %d; want 51000, 51001", records[0].SrcPort, records[1].SrcPort)
	}
}

func TestExtractDNSAnswersParsesAResponse(t *testing.T) {
	frame := ethIPv4Frame(17, [4]byte{172, 30, 0, 1}, [4]byte{172, 30, 0, 3}, udpSegment(53, 51000, buildDNSResponse("real-site.example.com", [4]byte{10, 0, 0, 1})))
	w := newPCAPWriter()
	w.addFrame(frame)
	answers := extractDNSAnswers(iterPCAPFrames(w.buf.Bytes()))
	ips, ok := answers["real-site.example.com"]
	if !ok || len(ips) != 1 || ips[0] != "10.0.0.1" {
		t.Fatalf("answers = %+v", answers)
	}
}

func TestSNIMismatchDetectsClientHelloToUnresolvedIP(t *testing.T) {
	records := []sniRecord{{Src: "172.30.0.3", Dst: "6.6.6.6", DstPort: 443, SNI: "evil.example.com"}}
	dnsAnswers := map[string][]string{"evil.example.com": {"93.184.216.34"}}
	mismatches := sniMismatches(records, dnsAnswers)
	if len(mismatches) != 1 || mismatches[0].Dst != "6.6.6.6" {
		t.Fatalf("mismatches = %+v", mismatches)
	}
}

func TestSNIMismatchSkipsHostnamesWithNoObservedDNSAnswer(t *testing.T) {
	records := []sniRecord{{Src: "172.30.0.3", Dst: "6.6.6.6", DstPort: 443, SNI: "unknown.example.com"}}
	mismatches := sniMismatches(records, map[string][]string{})
	if len(mismatches) != 0 {
		t.Fatalf("mismatches = %+v, want none (unverifiable, not a mismatch)", mismatches)
	}
}

func TestSNIMismatchAllowsMatchingResolvedIP(t *testing.T) {
	records := []sniRecord{{Src: "172.30.0.3", Dst: "93.184.216.34", DstPort: 443, SNI: "real-site.example.com"}}
	dnsAnswers := map[string][]string{"real-site.example.com": {"93.184.216.34"}}
	if mismatches := sniMismatches(records, dnsAnswers); len(mismatches) != 0 {
		t.Fatalf("mismatches = %+v, want none", mismatches)
	}
}

func TestIterPCAPFramesReturnsNilOnUnrecognizedMagic(t *testing.T) {
	if frames := iterPCAPFrames([]byte("not a pcap file, just some bytes here")); frames != nil {
		t.Fatalf("frames = %+v, want nil", frames)
	}
}

func TestIterPCAPFramesToleratesTruncatedFile(t *testing.T) {
	w := newPCAPWriter()
	w.addFrame(ethIPv4Frame(6, [4]byte{1, 2, 3, 4}, [4]byte{5, 6, 7, 8}, tcpSegment(1, 2, []byte("hello"))))
	truncated := w.buf.Bytes()[:len(w.buf.Bytes())-2] // cut off the tail of the last frame
	// Must not panic; the truncated final record is simply dropped.
	_ = iterPCAPFrames(truncated)
}

func TestParseClientHelloSNIRejectsNonHandshakeBytes(t *testing.T) {
	if _, found := parseClientHelloSNI([]byte{0x17, 0x03, 0x03, 0, 0, 0}); found {
		t.Error("expected no SNI found for a non-handshake TLS record (application data)")
	}
	if _, found := parseClientHelloSNI([]byte{0x01, 0x02}); found {
		t.Error("expected no SNI found for too-short input")
	}
}
