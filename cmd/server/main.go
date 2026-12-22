// Command server accepts known devices and writes their messages to the console
// and a log file. Logins, refusals and key changes also go to a security log.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"bitshift/logfile"
	"bitshift/session"
)

type server struct {
	keys    *registry
	sec     *slog.Logger
	idle    time.Duration
	content bool
	out     *log.Logger
}

func main() {
	addr := flag.String("addr", "127.0.0.1:9000", "address to listen on (use :9000 for all interfaces)")
	keys := flag.String("keys", "keys/server.json", "server key file made by keygen")
	logPath := flag.String("log", "server.log", "log file")
	secPath := flag.String("security-log", "security.log", "security event log (one JSON object per line)")
	logMB := flag.Int64("log-mb", 10, "start a new log file at this many megabytes")
	logKeep := flag.Int("log-keep", 5, "how many old log files to keep")
	content := flag.Bool("log-content", true, "print and log message text (false: only its length)")
	maxConns := flag.Int("max-conns", 100, "most connections at once")
	idle := flag.Duration("idle", 5*time.Minute, "drop a device that is silent for this long (clients ping every minute)")
	flag.Parse()

	if *maxConns < 1 {
		log.Fatal("-max-conns must be at least 1")
	}
	secFile, err := logfile.Open(*secPath, *logMB<<20, *logKeep)
	if err != nil {
		log.Fatal(err)
	}
	sec := slog.New(slog.NewJSONHandler(secFile, nil))
	reg, err := newRegistry(*keys, sec)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			log.Fatalf("%v (create keys with: go run ./cmd/keygen device1)", err)
		}
		log.Fatal(err)
	}
	f, err := logfile.Open(*logPath, *logMB<<20, *logKeep)
	if err != nil {
		log.Fatal(err)
	}
	// The file comes first: if the console goes away, logging continues.
	s := &server{reg, sec, *idle, *content, log.New(io.MultiWriter(f, os.Stdout), "", log.LstdFlags)}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	s.out.Printf("listening on %s, %d device(s), keys fingerprint %s", ln.Addr(), len(reg.cfg.Devices), reg.cfg.Fingerprint())
	sec.Info("server_started", "addr", ln.Addr().String(), "devices", len(reg.cfg.Devices), "fingerprint", reg.cfg.Fingerprint())
	go reg.watch()
	slots := make(chan struct{}, *maxConns)
	for {
		conn, err := ln.Accept()
		if ctx.Err() != nil {
			s.out.Print("shutting down")
			sec.Info("server_stopped")
			return
		}
		if err != nil {
			s.out.Printf("accept: %v", err)
			time.Sleep(100 * time.Millisecond) // e.g. out of file descriptors
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { conn.Close(); <-slots }()
				s.handle(conn)
			}()
		default:
			s.out.Printf("[%s] refused: %d connections already open", conn.RemoteAddr(), *maxConns)
			sec.Warn("too_many_connections", "addr", conn.RemoteAddr().String())
			conn.Close()
		}
	}
}

func (s *server) handle(conn net.Conn) {
	addr := conn.RemoteAddr()
	// Read the keys each time, so adding or revoking a device needs no restart.
	cfg, err := s.keys.load()
	if err != nil {
		s.out.Printf("[%s] refused: %v", addr, err)
		return
	}
	c, err := cfg.Codec()
	if err != nil {
		s.out.Printf("[%s] refused: %v", addr, err)
		return
	}
	sess, err := session.Accept(conn, c, func(name string) ([]byte, bool) {
		k, ok := cfg.Devices[name]
		return k, ok
	})
	if err != nil {
		s.out.Printf("[%s] refused: %v", addr, err)
		reason := "bad_protocol" // port scan, wrong program, or mismatched layout
		if errors.Is(err, session.ErrUnknownDevice) {
			reason = "unknown_device"
		} else if errors.Is(err, session.ErrNoProof) {
			reason = "wrong_key"
		}
		s.sec.Warn("login_failed", "reason", reason, "addr", addr.String(), "error", err.Error())
		return
	}
	if !s.keys.connected(sess.Device, cfg.Devices[sess.Device], conn) {
		s.out.Printf("[%s] refused: key was just revoked", addr)
		return
	}
	defer s.keys.disconnected(sess.Device, conn)
	who := fmt.Sprintf("[%s %s]", sess.Device, addr)
	s.out.Printf("%s authenticated", who)

	err = sess.Receive(s.idle, func(msg []byte) error {
		// %q escapes control codes, so a sender cannot forge log lines or send
		// escape sequences to the terminal.
		text := fmt.Sprintf("%s %q", who, msg)
		if !s.content {
			text = fmt.Sprintf("%s message, %d bytes", who, len(msg))
		}
		err := s.out.Output(2, text)
		if err != nil {
			s.sec.Error("message_not_stored", "device", sess.Device, "error", err.Error())
		}
		return err // on error the message is not confirmed
	})
	if errors.Is(err, io.EOF) {
		s.out.Printf("%s disconnected", who)
	} else {
		s.out.Printf("%s dropped: %v", who, err)
		if errors.Is(err, session.ErrAuth) {
			s.sec.Error("tampering", "device", sess.Device, "addr", addr.String())
		}
	}
}
