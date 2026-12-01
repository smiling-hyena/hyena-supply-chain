// trace-collector is a minimal replacement for the Falco gVisor plugin, which
// was removed from current Falco releases.
// It speaks gVisor's seccheck "remote" sink wire protocol directly (protobuf
// frames over a SOCK_SEQPACKET unix socket) and writes one JSON line per
// event to stdout -- raw log collection only, no rule matching, matching
// this prototype's stated scope.
//
// gvisor.dev/gvisor's own Go server scaffolding
// (pkg/sentry/seccheck/sinks/remote/server) can't be `go get`-ed: it imports
// pkg/sentry/seccheck/points/points_go_proto, which is generated at Bazel
// build time and never checked in or published, so the module is unbuildable
// outside gVisor's own Bazel build. The socket protocol itself (see
// pkg/sentry/seccheck/sinks/remote/wire/wire.go) is simple enough to
// reimplement directly; the .proto schemas are plain files we generated our
// own Go bindings from (see pointspb/).
package main

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	pb "dast-npm/trace-collector/pointspb"
)

const wireVersion = 1
const headerSize = 8 // uint16 HeaderSize + uint16 MessageType + uint32 DroppedCount

// messageTypeNew maps a wire header's MessageType to a constructor for the
// concrete proto.Message it carries. Values come straight from
// pkg/sentry/seccheck/points/common.proto's MessageType enum.
var messageTypeNew = map[uint16]func() proto.Message{
	1:  func() proto.Message { return &pb.Start{} },
	2:  func() proto.Message { return &pb.CloneInfo{} },
	3:  func() proto.Message { return &pb.ExecveInfo{} },
	4:  func() proto.Message { return &pb.ExitNotifyParentInfo{} },
	5:  func() proto.Message { return &pb.TaskExit{} },
	6:  func() proto.Message { return &pb.Syscall{} },
	7:  func() proto.Message { return &pb.Open{} },
	8:  func() proto.Message { return &pb.Close{} },
	9:  func() proto.Message { return &pb.Read{} },
	10: func() proto.Message { return &pb.Connect{} },
	11: func() proto.Message { return &pb.Execve{} },
	12: func() proto.Message { return &pb.Socket{} },
	13: func() proto.Message { return &pb.Chdir{} },
	14: func() proto.Message { return &pb.Setid{} },
	15: func() proto.Message { return &pb.Setresid{} },
	16: func() proto.Message { return &pb.Prlimit{} },
	17: func() proto.Message { return &pb.Pipe{} },
	18: func() proto.Message { return &pb.Fcntl{} },
	19: func() proto.Message { return &pb.Dup{} },
	20: func() proto.Message { return &pb.Signalfd{} },
	21: func() proto.Message { return &pb.Chroot{} },
	22: func() proto.Message { return &pb.Eventfd{} },
	23: func() proto.Message { return &pb.Clone{} },
	24: func() proto.Message { return &pb.Bind{} },
	25: func() proto.Message { return &pb.Accept{} },
	26: func() proto.Message { return &pb.TimerfdCreate{} },
	27: func() proto.Message { return &pb.TimerfdSetTime{} },
	28: func() proto.Message { return &pb.TimerfdGetTime{} },
	29: func() proto.Message { return &pb.Fork{} },
	30: func() proto.Message { return &pb.InotifyInit{} },
	31: func() proto.Message { return &pb.InotifyAddWatch{} },
	32: func() proto.Message { return &pb.InotifyRmWatch{} },
	33: func() proto.Message { return &pb.SocketPair{} },
	34: func() proto.Message { return &pb.Write{} },
	35: func() proto.Message { return &pb.MmapInfo{} },
	36: func() proto.Message { return &pb.Mmap{} },
	37: func() proto.Message { return &pb.Listen{} },
	38: func() proto.Message { return &pb.Ptrace{} },
}

var messageTypeName = map[uint16]string{
	1: "container/start", 2: "sentry/clone", 3: "sentry/execve", 4: "sentry/exit_notify_parent",
	5: "sentry/task_exit", 6: "syscall/raw", 7: "syscall/open", 8: "syscall/close", 9: "syscall/read",
	10: "syscall/connect", 11: "syscall/execve", 12: "syscall/socket", 13: "syscall/chdir",
	14: "syscall/setid", 15: "syscall/setresid", 16: "syscall/prlimit64", 17: "syscall/pipe",
	18: "syscall/fcntl", 19: "syscall/dup", 20: "syscall/signalfd", 21: "syscall/chroot",
	22: "syscall/eventfd", 23: "syscall/clone", 24: "syscall/bind", 25: "syscall/accept",
	26: "syscall/timerfd_create", 27: "syscall/timerfd_settime", 28: "syscall/timerfd_gettime",
	29: "syscall/fork", 30: "syscall/inotify_init", 31: "syscall/inotify_add_watch",
	32: "syscall/inotify_rm_watch", 33: "syscall/socketpair", 34: "syscall/write",
	35: "sentry/mmap", 36: "syscall/mmap", 37: "syscall/listen", 38: "syscall/ptrace",
}

type outputEvent struct {
	Time    string          `json:"time"`
	Type    string          `json:"type"`
	Dropped uint32          `json:"dropped,omitempty"`
	Data    json.RawMessage `json:"data,omitempty"`
	Error   string          `json:"error,omitempty"`
}

var (
	writeMu sync.Mutex
	out     io.Writer = os.Stdout
)

func writeEvent(msgType uint16, dropped uint32, payload []byte) {
	ev := outputEvent{
		Time:    time.Now().UTC().Format(time.RFC3339Nano),
		Type:    messageTypeName[msgType],
		Dropped: dropped,
	}
	if ev.Type == "" {
		ev.Type = fmt.Sprintf("unknown(%d)", msgType)
	}
	if newMsg, ok := messageTypeNew[msgType]; ok {
		msg := newMsg()
		if err := proto.Unmarshal(payload, msg); err != nil {
			ev.Error = err.Error()
		} else if j, err := protojson.Marshal(msg); err != nil {
			ev.Error = err.Error()
		} else {
			// ContextData.time_ns is the syscall occurrence time. Socket delivery can lag
			// behind a busy sentry, so using time.Now here would move an event across a
			// build/install/import boundary when PyPI applies its stage labels later.
			// Keep receipt time as a fallback for message types without ContextData.
			if contextual, ok := msg.(interface{ GetContextData() *pb.ContextData }); ok {
				if ns := contextual.GetContextData().GetTimeNs(); ns > 0 {
					ev.Time = time.Unix(0, ns).UTC().Format(time.RFC3339Nano)
				}
			}
			ev.Data = j
		}
	}
	line, err := json.Marshal(ev)
	if err != nil {
		log.Printf("marshal event: %v", err)
		return
	}
	writeMu.Lock()
	defer writeMu.Unlock()
	out.Write(append(line, '\n'))
}

// handshake performs the version exchange described in common.proto's
// Handshake message doc: read the sentry's Handshake, reply with ours.
func handshake(conn *net.UnixConn) error {
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		return fmt.Errorf("reading handshake: %w", err)
	}
	in := &pb.Handshake{}
	if err := proto.Unmarshal(buf[:n], in); err != nil {
		return fmt.Errorf("unmarshalling handshake: %w", err)
	}
	if in.GetVersion() != wireVersion {
		return fmt.Errorf("unsupported wire version %d, want %d", in.GetVersion(), wireVersion)
	}
	out, err := proto.Marshal(&pb.Handshake{Version: wireVersion})
	if err != nil {
		return err
	}
	_, err = conn.Write(out)
	return err
}

func handleClient(conn *net.UnixConn) {
	defer conn.Close()
	if err := handshake(conn); err != nil {
		log.Printf("handshake failed: %v", err)
		return
	}
	buf := make([]byte, 1<<20)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if err != io.EOF {
				log.Printf("client disconnected: %v", err)
			}
			return
		}
		if n < headerSize {
			log.Printf("message too small: %d bytes", n)
			continue
		}
		hdrSize := binary.LittleEndian.Uint16(buf[0:2])
		msgType := binary.LittleEndian.Uint16(buf[2:4])
		dropped := binary.LittleEndian.Uint32(buf[4:8])
		if int(hdrSize) > n {
			log.Printf("message truncated: header size %d, read %d", hdrSize, n)
			continue
		}
		payload := make([]byte, n-int(hdrSize))
		copy(payload, buf[hdrSize:n])
		writeEvent(msgType, dropped, payload)
	}
}

func main() {
	endpoint := flag.String("endpoint", "/tmp/gvisor_events.sock", "unix socket path to listen on")
	flag.Parse()

	os.Remove(*endpoint)
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: *endpoint, Net: "unixpacket"})
	if err != nil {
		log.Fatalf("listen on %s: %v", *endpoint, err)
	}
	defer l.Close()
	os.Chmod(*endpoint, 0666)

	fmt.Fprintf(os.Stderr, "trace-collector listening on %s\n", *endpoint)
	stopping := make(chan os.Signal, 1)
	signal.Notify(stopping, syscall.SIGTERM, os.Interrupt)
	defer signal.Stop(stopping)
	go func() { <-stopping; l.Close() }()
	var clients sync.WaitGroup
	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			break
		}
		clients.Add(1)
		go func() { defer clients.Done(); handleClient(conn) }()
	}
	drained := make(chan struct{})
	go func() { clients.Wait(); close(drained) }()
	select {
	case <-drained:
		// All connected containers reached EOF; no pending event writer remains.
		writeStopEvent("")
	case <-time.After(5 * time.Second):
		writeStopEvent("trace drain timed out")
		log.Print("trace drain timed out")
		os.Exit(1)
	}
}

func writeStopEvent(message string) {
	writeMu.Lock()
	defer writeMu.Unlock()
	_ = json.NewEncoder(out).Encode(outputEvent{Time: time.Now().UTC().Format(time.RFC3339Nano), Type: "collector/stop", Error: message})
}
