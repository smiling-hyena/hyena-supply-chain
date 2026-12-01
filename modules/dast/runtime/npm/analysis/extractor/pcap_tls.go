package main

// Classic-pcap + Ethernet/IPv4/TCP/UDP + TLS ClientHello SNI + DNS A-record
// parser, ported line-for-line in technique from
// PyPI/backend/app/pcap_tls.py (which does the same job with only Python's
// stdlib `struct`). That file's existence disproves the assumption
// signals_network.go's own KnownGaps used to state -- "not in Go's stdlib" --
// this is plain byte-level framing, and Go's `encoding/binary` covers it the
// same way `struct` does in Python. No third-party dependency added.
//
// network.pcap is collected (collectors/tcpdump.sh) but was never parsed
// here before; this closes that gap so SNI-vs-actual-resolved-IP mismatch
// (a domain-fronting/C2 tell) is now a real signal instead of raw packets
// nobody reads.

import (
	"encoding/binary"
	"os"
	"strings"
)

// pcapMagics mirrors PyPI's _MAGICS: classic pcap magic numbers for both
// byte orders and both timestamp resolutions (usec/nsec). pcapng
// (0x0A0D0D0A) is deliberately unsupported -- tcpdump on the sandbox's own
// Ubuntu image writes classic pcap by default (see collectors/tcpdump.sh).
var pcapMagics = map[uint32]binary.ByteOrder{
	0xA1B2C3D4: binary.LittleEndian,
	0xD4C3B2A1: binary.BigEndian,
	0xA1B23C4D: binary.LittleEndian,
	0x4D3CB2A1: binary.BigEndian,
}

// iterPCAPFrames returns every captured frame's payload bytes (post global
// header, one entry per packet record) from a classic-pcap file. A capture
// file is untrusted input (attacker-influenced traffic timing/content, not
// attacker-controlled bytes of the file itself, but still not trusted) --
// any framing inconsistency just truncates the frame list rather than
// panicking or erroring, matching pcap_tls.py's own "unrecognized magic
// yields no packets" contract.
func iterPCAPFrames(data []byte) [][]byte {
	if len(data) < 24 {
		return nil
	}
	order, ok := pcapMagics[binary.LittleEndian.Uint32(data[:4])]
	if !ok {
		order, ok = pcapMagics[binary.BigEndian.Uint32(data[:4])]
		if !ok {
			return nil
		}
	}
	var frames [][]byte
	offset := 24
	for offset+16 <= len(data) {
		inclLen := order.Uint32(data[offset+8 : offset+12])
		offset += 16
		if offset+int(inclLen) > len(data) {
			break
		}
		frames = append(frames, data[offset:offset+int(inclLen)])
		offset += int(inclLen)
	}
	return frames
}

type ipv4Segment struct {
	SrcIP, DstIP     string
	SrcPort, DstPort uint16
	Payload          []byte
}

func ipv4String(b []byte) string {
	return intToStr(int(b[0])) + "." + intToStr(int(b[1])) + "." + intToStr(int(b[2])) + "." + intToStr(int(b[3]))
}

func intToStr(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [3]byte
	i := 3
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// parseIPv4TCP: Ethernet -> IPv4 -> TCP only, matching what the sandbox's
// docker0 bridge actually carries -- see pcap_tls.py's _parse_ipv4_tcp.
func parseIPv4TCP(frame []byte) (ipv4Segment, bool) {
	if len(frame) < 14 {
		return ipv4Segment{}, false
	}
	if binary.BigEndian.Uint16(frame[12:14]) != 0x0800 {
		return ipv4Segment{}, false
	}
	ip := frame[14:]
	if len(ip) < 20 {
		return ipv4Segment{}, false
	}
	ihl := int(ip[0]&0x0F) * 4
	if ip[9] != 6 || len(ip) < ihl+20 {
		return ipv4Segment{}, false
	}
	srcIP, dstIP := ipv4String(ip[12:16]), ipv4String(ip[16:20])
	tcp := ip[ihl:]
	srcPort, dstPort := binary.BigEndian.Uint16(tcp[0:2]), binary.BigEndian.Uint16(tcp[2:4])
	dataOffset := int((tcp[12]>>4)&0x0F) * 4
	if dataOffset > len(tcp) {
		return ipv4Segment{}, false
	}
	return ipv4Segment{SrcIP: srcIP, DstIP: dstIP, SrcPort: srcPort, DstPort: dstPort, Payload: tcp[dataOffset:]}, true
}

func parseIPv4UDP(frame []byte) (ipv4Segment, bool) {
	if len(frame) < 14 {
		return ipv4Segment{}, false
	}
	if binary.BigEndian.Uint16(frame[12:14]) != 0x0800 {
		return ipv4Segment{}, false
	}
	ip := frame[14:]
	if len(ip) < 20 {
		return ipv4Segment{}, false
	}
	ihl := int(ip[0]&0x0F) * 4
	if ip[9] != 17 || len(ip) < ihl+8 {
		return ipv4Segment{}, false
	}
	srcIP, dstIP := ipv4String(ip[12:16]), ipv4String(ip[16:20])
	udp := ip[ihl:]
	srcPort, dstPort := binary.BigEndian.Uint16(udp[0:2]), binary.BigEndian.Uint16(udp[2:4])
	return ipv4Segment{SrcIP: srcIP, DstIP: dstIP, SrcPort: srcPort, DstPort: dstPort, Payload: udp[8:]}, true
}

// parseClientHelloSNI walks a TLS ClientHello's plaintext bytes (sent before
// any encryption is negotiated -- no MITM/cert injection needed) looking for
// the server_name extension. Mirrors pcap_tls.py's parse_client_hello_sni
// exactly, field-for-field. Any malformed/short/out-of-range input returns
// ("", false) instead of panicking -- a capture is untrusted input.
func parseClientHelloSNI(payload []byte) (string, bool) {
	defer func() { recover() }() //nolint:errcheck // any slice-bounds panic on malformed input -> not found
	if len(payload) < 6 || payload[0] != 0x16 || payload[5] != 0x01 {
		return "", false
	}
	pos := 5 + 4 + 2 + 32 // handshake header(4) + client_version(2) + random(32)
	if pos >= len(payload) {
		return "", false
	}
	sessionIDLen := int(payload[pos])
	pos += 1 + sessionIDLen
	if pos+2 > len(payload) {
		return "", false
	}
	cipherSuitesLen := int(binary.BigEndian.Uint16(payload[pos : pos+2]))
	pos += 2 + cipherSuitesLen
	if pos >= len(payload) {
		return "", false
	}
	compressionLen := int(payload[pos])
	pos += 1 + compressionLen
	if pos+2 > len(payload) {
		return "", false
	}
	extensionsLen := int(binary.BigEndian.Uint16(payload[pos : pos+2]))
	pos += 2
	end := pos + extensionsLen
	if end > len(payload) {
		end = len(payload)
	}
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(payload[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(payload[pos+2 : pos+4]))
		pos += 4
		if extType == 0x0000 { // server_name
			sniPos := pos + 2 + 1 // server_name_list_len(2) + name_type(1)
			if sniPos+2 > len(payload) {
				return "", false
			}
			nameLen := int(binary.BigEndian.Uint16(payload[sniPos : sniPos+2]))
			sniPos += 2
			if sniPos+nameLen > len(payload) {
				return "", false
			}
			return string(payload[sniPos : sniPos+nameLen]), true
		}
		pos += extLen
	}
	return "", false
}

// sniRecord is one TLS connection that announced a hostname. The json tags are
// the point: these fields used to ship untagged, so Go's exported names went
// into network_signals.json as "Src"/"Dst"/"DstPort"/"SNI" while every
// neighbouring array in that same file used snake_case -- and PyPI's identical
// array (pcap_tls.extract_sni_records) used snake_case too. A consumer reading
// both ecosystems had to special-case this one array. src_port is carried for
// the same reason PyPI carries it: it is what tells two connections to one host
// apart from one connection reported twice.
type sniRecord struct {
	Src     string `json:"src"`
	Dst     string `json:"dst"`
	SrcPort uint16 `json:"src_port"`
	DstPort uint16 `json:"dst_port"`
	SNI     string `json:"sni"`
}

func extractSNIRecords(frames [][]byte) []sniRecord {
	var records []sniRecord
	for _, frame := range frames {
		seg, ok := parseIPv4TCP(frame)
		if !ok {
			continue
		}
		sni, found := parseClientHelloSNI(seg.Payload)
		if found && sni != "" {
			records = append(records, sniRecord{Src: seg.SrcIP, Dst: seg.DstIP, SrcPort: seg.SrcPort, DstPort: seg.DstPort, SNI: sni})
		}
	}
	return records
}

// decodeDNSName reads a (possibly compressed) DNS name starting at pos.
// DNS answer names are compressed as a pointer back to the question's name
// in virtually every real response (RFC 1035 4.1.4) -- a compression
// pointer is followed, not just skipped, or almost every real-world answer
// would decode to an empty name and land in extract_dns_answers's map under
// the wrong (empty-string) key, silently breaking sni_mismatches for the
// overwhelming majority of actual DNS traffic. `jumps` bounds pointer-chain
// following against a malicious/malformed capture looping forever (pcap
// content is untrusted input).
//
// Returns (decoded name, position immediately after this name's own bytes
// in the ORIGINAL stream) -- for a compressed name that's right after the
// 2-byte pointer, regardless of how many further pointers get followed to
// resolve the label content itself.
func decodeDNSName(msg []byte, pos int) (string, int) {
	var labels []string
	resumeAt := -1
	jumps := 0
	for pos < len(msg) && jumps < 20 {
		length := int(msg[pos])
		if length == 0 {
			pos++
			break
		}
		if length&0xC0 == 0xC0 {
			if pos+1 >= len(msg) {
				break
			}
			if resumeAt < 0 {
				resumeAt = pos + 2
			}
			pos = (int(msg[pos]&0x3F) << 8) | int(msg[pos+1])
			jumps++
			continue
		}
		pos++
		if pos+length > len(msg) {
			break
		}
		labels = append(labels, string(msg[pos:pos+length]))
		pos += length
	}
	if resumeAt >= 0 {
		pos = resumeAt
	}
	return strings.Join(labels, "."), pos
}

// extractDNSAnswers: domain -> resolved A-record IPs, parsed from DNS
// response packets in the capture. Used to check whether a ClientHello's
// SNI actually matches the IP that was looked up for it (see sniMismatches).
func extractDNSAnswers(frames [][]byte) map[string][]string {
	answers := map[string][]string{}
	for _, frame := range frames {
		func() {
			defer func() { recover() }() //nolint:errcheck // malformed DNS payload -> skip this frame
			seg, ok := parseIPv4UDP(frame)
			if !ok || seg.SrcPort != 53 || len(seg.Payload) < 12 {
				return
			}
			msg := seg.Payload
			flags := binary.BigEndian.Uint16(msg[2:4])
			qdcount := binary.BigEndian.Uint16(msg[4:6])
			ancount := binary.BigEndian.Uint16(msg[6:8])
			if flags&0x8000 == 0 || ancount == 0 { // QR bit: only responses carry answers
				return
			}
			pos := 12
			for range int(qdcount) {
				_, pos = decodeDNSName(msg, pos)
				pos += 4 // qtype + qclass
			}
			for range int(ancount) {
				var name string
				name, pos = decodeDNSName(msg, pos)
				if pos+10 > len(msg) {
					return
				}
				rtype := binary.BigEndian.Uint16(msg[pos : pos+2])
				rdlength := binary.BigEndian.Uint16(msg[pos+8 : pos+10])
				pos += 10
				if pos+int(rdlength) > len(msg) {
					return
				}
				if rtype == 1 && rdlength == 4 { // A record
					ip := ipv4String(msg[pos : pos+4])
					key := trimTrailingDot(name)
					answers[key] = append(answers[key], ip)
				}
				pos += int(rdlength)
			}
		}()
	}
	return answers
}

func trimTrailingDot(s string) string {
	for len(s) > 0 && s[len(s)-1] == '.' {
		s = s[:len(s)-1]
	}
	return s
}

type sniMismatch struct {
	Src         string   `json:"src"`
	Dst         string   `json:"dst"`
	SrcPort     uint16   `json:"src_port"`
	DstPort     uint16   `json:"dst_port"`
	SNI         string   `json:"sni"`
	ResolvedIPs []string `json:"resolved_ips"`
}

// sniMismatches: a ClientHello's destination IP that's absent from every
// DNS answer this run ever saw for that hostname -- a real hit means the
// TLS session's destination and its DNS-resolved address disagree, a
// domain-fronting/C2 tell. No DNS answer observed at all for the hostname
// is "unverifiable", not a mismatch (mirrors pcap_tls.py's sni_mismatches).
func sniMismatches(records []sniRecord, dnsAnswers map[string][]string) []sniMismatch {
	var mismatches []sniMismatch
	for _, r := range records {
		knownIPs, seen := dnsAnswers[r.SNI]
		if !seen {
			continue
		}
		if !containsStr(knownIPs, r.Dst) {
			mismatches = append(mismatches, sniMismatch{Src: r.Src, Dst: r.Dst, SrcPort: r.SrcPort, DstPort: r.DstPort, SNI: r.SNI, ResolvedIPs: knownIPs})
		}
	}
	return mismatches
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func loadPCAPFrames(pcapPath string) [][]byte {
	data, err := os.ReadFile(pcapPath)
	if err != nil {
		return nil
	}
	return iterPCAPFrames(data)
}
