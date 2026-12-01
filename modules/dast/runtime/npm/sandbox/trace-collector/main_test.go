package main

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	pb "dast-npm/trace-collector/pointspb"
	"google.golang.org/protobuf/proto"
)

func TestHandleClientDrainsFinalFrameBeforeEOF(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("unixpacket requires Linux")
	}
	dir := t.TempDir()
	listener, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: filepath.Join(dir, "s"), Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	file, err := os.Create(filepath.Join(dir, "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	previous := out
	out = file
	defer func() { out = previous }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.AcceptUnix()
		if err != nil {
			return
		}
		handleClient(conn)
	}()
	client, err := net.DialUnix("unixpacket", nil, listener.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	hello, _ := proto.Marshal(&pb.Handshake{Version: wireVersion})
	if _, err := client.Write(hello); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(make([]byte, 1024)); err != nil {
		t.Fatal(err)
	}
	payload, _ := proto.Marshal(&pb.Execve{Pathname: "/tmp/final-payload"})
	frame := make([]byte, headerSize+len(payload))
	binary.LittleEndian.PutUint16(frame, headerSize)
	binary.LittleEndian.PutUint16(frame[2:], 11)
	copy(frame[headerSize:], payload)
	if _, err := client.Write(frame); err != nil {
		t.Fatal(err)
	}
	client.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not drain")
	}
	file.Seek(0, 0)
	var event outputEvent
	if err := json.NewDecoder(file).Decode(&event); err != nil {
		t.Fatal(err)
	}
	if event.Type != "syscall/execve" || event.Error != "" {
		t.Fatalf("bad event: %+v", event)
	}
	var data map[string]any
	json.Unmarshal(event.Data, &data)
	if data["pathname"] != "/tmp/final-payload" {
		t.Fatal("last frame lost")
	}
}

func TestWriteEventUsesContextOccurrenceTime(t *testing.T) {
	want := time.Date(2026, 8, 21, 13, 48, 11, 123456789, time.UTC)
	payload, err := proto.Marshal(&pb.Execve{ContextData: &pb.ContextData{TimeNs: want.UnixNano()}})
	if err != nil {
		t.Fatal(err)
	}

	file, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	previous := out
	out = file
	defer func() { out = previous }()
	writeEvent(11, 0, payload)

	file.Seek(0, 0)
	var event outputEvent
	if err := json.NewDecoder(file).Decode(&event); err != nil {
		t.Fatal(err)
	}
	if event.Time != want.Format(time.RFC3339Nano) {
		t.Fatalf("time = %q, want occurrence time %q", event.Time, want.Format(time.RFC3339Nano))
	}
}
