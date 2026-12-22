package main

import (
	"bytes"
	"io"
	"log"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"bitshift/config"
	"bitshift/session"
)

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) waitFor(t *testing.T, parts ...string) {
	t.Helper()
	for i := 0; i < 200; i++ {
		s.mu.Lock()
		out := s.b.String()
		s.mu.Unlock()
		for _, line := range strings.Split(out, "\n") {
			ok := true
			for _, p := range parts {
				ok = ok && strings.Contains(line, p)
			}
			if ok {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no event with %q in:\n%s", parts, s.b.String())
}

func TestSecurityEvents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.json")
	key := func(b byte) config.Hex { return bytes.Repeat([]byte{b}, 32) }
	cfg := &config.Server{
		Layout:  config.Layout{Offset: 3, ShiftKey: config.Hex("shift")},
		Devices: map[string]config.Hex{"pump": key(1), "door": key(2)},
	}
	save := func() {
		if err := config.SaveJSON(path, cfg); err != nil {
			t.Fatal(err)
		}
	}
	save()
	var events safeBuffer
	sec := slog.New(slog.NewJSONHandler(&events, nil))
	reg, err := newRegistry(path, sec)
	if err != nil {
		t.Fatal(err)
	}
	s := &server{reg, sec, time.Minute, true, log.New(io.Discard, "", 0)}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); s.handle(c) }()
		}
	}()
	c, _ := cfg.Codec()
	dial := func(name string, k []byte) (*session.Session, error) {
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		sess, err := session.Connect(conn, c, name, k)
		if err != nil {
			conn.Close()
		}
		return sess, err
	}

	pump, err := dial("pump", key(1))
	if err != nil {
		t.Fatal(err)
	}
	events.waitFor(t, `"login"`, `"pump"`)
	if _, err := dial("pump", key(1)); err != nil {
		t.Fatal(err)
	}
	events.waitFor(t, "duplicate_session", `"pump"`)
	if _, err := dial("pump", key(9)); err == nil {
		t.Fatal("wrong key accepted")
	}
	events.waitFor(t, "login_failed", "wrong_key")
	if _, err := dial("ghost", key(1)); err == nil {
		t.Fatal("unknown device accepted")
	}
	events.waitFor(t, "login_failed", "unknown_device")
	raw, _ := net.Dial("tcp", ln.Addr().String())
	raw.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	defer raw.Close()
	events.waitFor(t, "login_failed", "bad_protocol")

	door, err := dial("door", key(2))
	if err != nil {
		t.Fatal(err)
	}
	delete(cfg.Devices, "pump")
	cfg.Devices["intruder"] = key(3)
	save()
	reg.load()
	events.waitFor(t, "keys_changed", `"added":["intruder"]`, `"removed":["pump"]`)
	events.waitFor(t, "revoked_disconnected", `"pump"`)
	if err := pump.Send([]byte("still here?")); err == nil {
		t.Error("revoked device could still send")
	}
	if err := door.Send([]byte("fine")); err != nil {
		t.Errorf("other device was cut off: %v", err)
	}
	for _, k := range cfg.Devices {
		if strings.Contains(events.b.String(), string(must(k.MarshalText()))) {
			t.Error("a key was written to the security log")
		}
	}
}

func must(b []byte, _ error) []byte { return b }
