package main

import (
	"encoding/binary"
	"math"
	"os"
	"sort"
	"strings"
	"time"
)

// Which process made a DNS query or a sinkholed request.
//
// Neither the resolver nor the sinkhole sees a process: they sit outside the
// sandbox. What they do see is the client's source port -- dnsmasq with
// --log-queries=extra, netsim's client_port -- and the packet capture holds the
// packet that left from that port, with its time and its original destination.
// gVisor's connect() at that moment, to that destination, names the process.
// The connect carries no source port of its own, so the last step is by time;
// a packet leaves within a millisecond of its connect (well under a millisecond in
// practice), and two processes connecting to the same place inside that margin are
// reported as ambiguous rather than guessed.

type networkActor struct {
	Pid  int32 `json:"pid,omitempty"`
	Ppid int32 `json:"ppid,omitempty"`
	// socket: the packet from this request's own port, then the connect() at its
	// moment. time_nearest: no packet to go by, the nearest connect() in time.
	// ambiguous: connects from more than one process fit; see CandidatePids.
	Attribution   string  `json:"attribution,omitempty"`
	CandidatePids []int32 `json:"candidate_pids,omitempty"`
	// The code that opened the connection or asked for the name, from hook.cjs
	// (net-access.log). It tells a dependency's SDK from the package inside the
	// one process the require probe loads them both into.
	OriginFile string `json:"origin_file,omitempty"`
	OriginLine int    `json:"origin_line,omitempty"`
	origin     *hookEvent
}

// withOrigin records the hook record that opened the socket or made the lookup.
func (n networkActor) withOrigin(e *hookEvent) networkActor {
	if e == nil {
		return n
	}
	n.origin = e
	if e.OriginFile != nil {
		n.OriginFile = *e.OriginFile
	}
	n.OriginLine = e.OriginLine
	return n
}

const (
	attributionSocket      = "socket"
	attributionTimeNearest = "time_nearest"
	attributionAmbiguous   = "ambiguous"
	// hook_port: hook.cjs recorded the socket whose local port is the request's
	// client port, and the pid it wrote is the process.
	attributionHookPort = "hook_port"

	// How far before its query reaches dnsmasq the hook may have seen a lookup.
	lookupLeadWindow = 2 * time.Second

	// How long before its packet a connect() may have started, and how far apart
	// two processes' connects must be for the nearer one to count.
	connectLeadWindow  = 200 * time.Millisecond
	connectClockSlack  = 2 * time.Millisecond
	ambiguityMargin    = time.Millisecond
	packetLookbackSpan = 60 * time.Second
	// netsim writes the request after the TCP and TLS handshakes; dnsmasq's line
	// is stamped as it arrives. Either can trail its packet, never lead it by more.
	requestAfterPacket = 2 * time.Second
)

type pcapPacket struct {
	Time             time.Time
	UDP              bool
	SrcIP, DstIP     string
	SrcPort, DstPort uint16
	SYN, ACK         bool
}

// loadPCAPPackets reads every IPv4 TCP/UDP packet with its capture time. The
// TLS/DNS parsers in pcap_tls.go only need payloads; this needs the moment and
// the TCP flags, which they drop.
func loadPCAPPackets(path string) []pcapPacket {
	data, err := os.ReadFile(path)
	if err != nil || len(data) < 24 {
		return nil
	}
	magic := binary.LittleEndian.Uint32(data[:4])
	order, ok := pcapMagics[magic]
	if !ok {
		magic = binary.BigEndian.Uint32(data[:4])
		if order, ok = pcapMagics[magic]; !ok {
			return nil
		}
	}
	nanos := magic == 0xA1B23C4D || magic == 0x4D3CB2A1
	var out []pcapPacket
	for offset := 24; offset+16 <= len(data); {
		sec := int64(order.Uint32(data[offset : offset+4]))
		frac := int64(order.Uint32(data[offset+4 : offset+8]))
		inclLen := int(order.Uint32(data[offset+8 : offset+12]))
		offset += 16
		if offset+inclLen > len(data) {
			break
		}
		frame := data[offset : offset+inclLen]
		offset += inclLen
		if !nanos {
			frac *= 1000
		}
		at := time.Unix(sec, frac).UTC()
		if seg, ok := parseIPv4TCP(frame); ok {
			flags := tcpFlags(frame)
			out = append(out, pcapPacket{Time: at, SrcIP: seg.SrcIP, DstIP: seg.DstIP, SrcPort: seg.SrcPort, DstPort: seg.DstPort,
				SYN: flags&0x02 != 0, ACK: flags&0x10 != 0})
		} else if seg, ok := parseIPv4UDP(frame); ok {
			out = append(out, pcapPacket{Time: at, UDP: true, SrcIP: seg.SrcIP, DstIP: seg.DstIP, SrcPort: seg.SrcPort, DstPort: seg.DstPort})
		}
	}
	return out
}

// tcpFlags is the flags byte of an Ethernet/IPv4/TCP frame parseIPv4TCP accepted.
func tcpFlags(frame []byte) byte {
	ihl := int(frame[14]&0x0F) * 4
	if len(frame) < 14+ihl+14 {
		return 0
	}
	return frame[14+ihl+13]
}

type timedConnect struct {
	at   time.Time
	pid  int32
	ip   string
	port uint16
}

type actorIndex struct {
	containerIP string
	connects    []timedConnect
	packets     []pcapPacket
	parent      map[int32]int32
}

func newActorIndex(raw rawLogs, packets []pcapPacket, parent map[int32]int32) actorIndex {
	x := actorIndex{containerIP: raw.NetworkInfo.ContainerIP, packets: packets, parent: parent}
	for _, ev := range raw.Trace {
		if ev.Type != "syscall/connect" {
			continue
		}
		ip, port, ok := parseSockaddr(ev.Data.Address)
		at, tok := parseTime(ev.Time)
		if !ok || !tok {
			continue
		}
		x.connects = append(x.connects, timedConnect{at: at, pid: ev.Data.ContextData.ThreadGroupId, ip: ip, port: port})
	}
	return x
}

// forRequest attributes a sinkholed request by its client port. Without a port
// (a run from before netsim recorded it) or without the SYN, it returns nothing
// and attributeRequests falls back to the nearest connect.
func (x actorIndex) forRequest(clientPort int, at string) networkActor {
	when, ok := parseTime(at)
	if clientPort <= 0 || !ok {
		return networkActor{}
	}
	syn, found := x.lastPacket(when, func(p pcapPacket) bool {
		return !p.UDP && p.SYN && !p.ACK && int(p.SrcPort) == clientPort
	})
	if !found {
		return networkActor{}
	}
	// The packet's destination is the one the process asked for: the capture is
	// on the bridge, before the sinkhole's DNAT rewrites it.
	return x.pick(syn.Time, attributionSocket, func(c timedConnect) bool {
		return c.ip == syn.DstIP && c.port == syn.DstPort
	})
}

// forQuery attributes a DNS query. With dnsmasq's client port the UDP packet
// gives the moment; without it, dnsmasq's own nanosecond stamp does.
func (x actorIndex) forQuery(clientPort int, at string) networkActor {
	when, ok := parseTime(at)
	if !ok {
		return networkActor{}
	}
	isDNS := func(c timedConnect) bool { return c.port == 53 }
	if clientPort > 0 {
		if pkt, found := x.lastPacket(when, func(p pcapPacket) bool {
			return p.UDP && p.DstPort == 53 && int(p.SrcPort) == clientPort
		}); found {
			return x.pick(pkt.Time, attributionSocket, isDNS)
		}
	}
	return x.pick(when, attributionTimeNearest, isDNS)
}

// lastPacket is the latest packet from the container that keep accepts, sent no
// later than the record that names it (plus the record's own lag).
func (x actorIndex) lastPacket(record time.Time, keep func(pcapPacket) bool) (pcapPacket, bool) {
	var best pcapPacket
	found := false
	for _, p := range x.packets {
		if x.containerIP != "" && p.SrcIP != x.containerIP {
			continue
		}
		if !keep(p) || p.Time.After(record.Add(requestAfterPacket)) || p.Time.Before(record.Add(-packetLookbackSpan)) {
			continue
		}
		if !found || p.Time.After(best.Time) {
			best, found = p, true
		}
	}
	return best, found
}

// pick is the process whose connect() best explains a packet at ref. Connects
// from one process (any of its threads) are one candidate; two processes inside
// ambiguityMargin of each other are not told apart.
func (x actorIndex) pick(ref time.Time, how string, keep func(timedConnect) bool) networkActor {
	type candidate struct {
		pid int32
		gap time.Duration
	}
	best := map[int32]time.Duration{}
	for _, c := range x.connects {
		if !keep(c) {
			continue
		}
		gap := ref.Sub(c.at)
		if gap < -connectClockSlack || gap > connectLeadWindow {
			continue
		}
		if prev, ok := best[c.pid]; !ok || absDuration(gap) < absDuration(prev) {
			best[c.pid] = gap
		}
	}
	if len(best) == 0 {
		return networkActor{}
	}
	var cands []candidate
	for pid, gap := range best {
		cands = append(cands, candidate{pid, absDuration(gap)})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].gap != cands[j].gap {
			return cands[i].gap < cands[j].gap
		}
		return cands[i].pid < cands[j].pid
	})
	if len(cands) > 1 && cands[1].gap-cands[0].gap < ambiguityMargin {
		var pids []int32
		for _, c := range cands {
			if c.gap-cands[0].gap < ambiguityMargin {
				pids = append(pids, c.pid)
			}
		}
		sort.Slice(pids, func(i, j int) bool { return pids[i] < pids[j] })
		return networkActor{Attribution: attributionAmbiguous, CandidatePids: pids}
	}
	pid := cands[0].pid
	return networkActor{Pid: pid, Ppid: x.parent[pid], Attribution: how}
}

func absDuration(d time.Duration) time.Duration {
	return time.Duration(math.Abs(float64(d)))
}

// annotateNetworkActors fills the actor on every DNS query and sinkholed request.
// Owners are decided later, by the attributor, from the pid set here.
func annotateNetworkActors(raw *rawLogs) {
	parent := buildLineage(*raw, execveCommands(*raw)).parent
	x := newActorIndex(*raw, loadPCAPPackets(raw.LogDir+"/network.pcap"), parent)
	for i := range raw.DNS {
		if raw.DNS[i].Kind == "query" {
			actor := x.forQuery(raw.DNS[i].ClientPort, raw.DNS[i].Time)
			raw.DNS[i].networkActor = actor.withOrigin(lookupOrigin(raw.NetAccess, actor.Pid, raw.DNS[i].Domain, raw.DNS[i].Time))
		}
	}
	for i := range raw.Netsim {
		actor := x.forRequest(raw.Netsim[i].ClientPort, raw.Netsim[i].Time)
		origin := socketOrigin(raw.NetAccess, raw.Netsim[i].ClientPort, raw.Netsim[i].Time)
		if origin != nil && origin.Pid > 0 && int32(origin.Pid) != actor.Pid {
			// The hook wrote the pid of the process that owned the socket with this
			// exact port; that outranks a match by time, and fills one the capture
			// could not make.
			pid := int32(origin.Pid)
			actor = networkActor{Pid: pid, Ppid: parent[pid], Attribution: attributionHookPort}
		}
		raw.Netsim[i].networkActor = actor.withOrigin(origin)
	}
}

// socketOrigin is the hook record of the connection whose local port is the
// request's client port, the latest one established before the request.
func socketOrigin(net []hookEvent, clientPort int, at string) *hookEvent {
	when, ok := parseTime(at)
	if clientPort <= 0 || !ok {
		return nil
	}
	var best *hookEvent
	var bestAt time.Time
	for i := range net {
		e := &net[i]
		if e.Type != "connect" || e.LocalPort != clientPort {
			continue
		}
		t, ok := parseTime(e.Time)
		if !ok || t.After(when.Add(requestAfterPacket)) || t.Before(when.Add(-packetLookbackSpan)) {
			continue
		}
		if best == nil || t.After(bestAt) {
			best, bestAt = e, t
		}
	}
	return best
}

// lookupOrigin is the hook record behind a DNS query: the same process (when
// known) asking for the same name shortly before, by a socket connect to that
// host or by dns.lookup. A record whose whole stack was Node's names no code --
// Node resolves a socket's host on a later tick, so its own lookup is one of
// those -- and is passed over for one that does.
func lookupOrigin(net []hookEvent, pid int32, domain, at string) *hookEvent {
	when, ok := parseTime(at)
	if !ok || domain == "" {
		return nil
	}
	var best *hookEvent
	var bestAt time.Time
	for i := range net {
		e := &net[i]
		name, stamp := e.Hostname, e.Time
		switch e.Type {
		case "lookup", "connect_call":
			if e.Type == "connect_call" {
				name = e.Host
			}
		case "connect":
			name, stamp = e.Host, e.StartedAt
		default:
			continue
		}
		if !strings.EqualFold(strings.TrimSuffix(name, "."), domain) || (pid > 0 && int32(e.Pid) != pid) {
			continue
		}
		if e.OriginFile == nil || *e.OriginFile == "" {
			continue
		}
		t, ok := parseTime(stamp)
		if !ok || t.After(when.Add(connectClockSlack)) || t.Before(when.Add(-lookupLeadWindow)) {
			continue
		}
		if best == nil || t.After(bestAt) {
			best, bestAt = e, t
		}
	}
	return best
}

// connectOrigin is the hook record of a connect() the trace saw: the same
// process, the same peer, established after the call.
func connectOrigin(net []hookEvent, pid int32, ip string, port uint16, at string) *hookEvent {
	when, ok := parseTime(at)
	if !ok {
		return nil
	}
	var best *hookEvent
	var bestGap time.Duration
	for i := range net {
		e := &net[i]
		if e.Type != "connect" || int32(e.Pid) != pid || e.RemotePort != int(port) || strings.TrimPrefix(e.RemoteAddress, "::ffff:") != ip {
			continue
		}
		t, ok := parseTime(e.Time)
		if !ok {
			continue
		}
		gap := t.Sub(when)
		if gap < -connectClockSlack || gap > packetLookbackSpan {
			continue
		}
		if best == nil || gap < bestGap {
			best, bestGap = e, gap
		}
	}
	return best
}
