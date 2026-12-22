// Command mitm is a man-in-the-middle demonstration for this project. It sits
// between the client and server, passes every TCP byte on unchanged, and shows
// what someone in that position can see. Use it only on your own traffic.
//
//	client  -->  mitm :9001  -->  server :9000
package main

import (
	"context"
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

	"bitshift/config"
)

func main() {
	log.SetFlags(0)
	listen := flag.String("listen", "127.0.0.1:9001", "address the client connects to")
	target := flag.String("server", "127.0.0.1:9000", "address of the real server")
	know := flag.String("know", "nothing", `what the attacker has: "nothing", "layout" (offset and shift key) or "key" (a stolen device key)`)
	keys := flag.String("keys", "keys/device1.json", "device key file, read only for -know layout or key")
	full := flag.Bool("full", false, "show all raw bytes, not just the start of each chunk")
	flag.Parse()

	opt := options{full: *full}
	switch *know {
	case "nothing":
	case "layout", "key":
		dev, err := config.LoadDevice(*keys)
		if err != nil {
			log.Fatal(err)
		}
		opt.shiftKey = dev.ShiftKey
		if *know == "key" {
			opt.key = dev.Key
		}
	default:
		log.Fatalf("unknown -know value %q", *know)
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); ln.Close() }()

	fmt.Printf("mitm: %s --> %s, attacker knows: %s\n", ln.Addr(), *target, *know)
	out := &lockedWriter{w: os.Stdout}
	for id := 1; ; id++ {
		client, err := ln.Accept()
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			log.Printf("accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go relay(client, *target, newObserver(out, id, opt))
	}
}

// relay copies bytes both ways, unchanged, until either side closes.
func relay(client net.Conn, target string, obs *observer) {
	defer client.Close()
	server, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		obs.printf("cannot reach the server: %v\n", err)
		return
	}
	defer server.Close()
	obs.start(client.RemoteAddr(), server.RemoteAddr())

	var wg sync.WaitGroup
	pump := func(dst, src net.Conn, d direction) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				obs.saw(d, buf[:n]) // looks at the bytes, never changes them
				if _, werr := dst.Write(buf[:n]); werr != nil {
					err = werr
				}
			}
			if err != nil {
				// Pass the close on, so the other side sees what it would without us.
				dst.(*net.TCPConn).CloseWrite()
				return
			}
		}
	}
	wg.Add(2)
	go pump(server, client, fromClient)
	go pump(client, server, fromServer)
	wg.Wait()
	obs.finish()
}

// lockedWriter keeps output from different connections from mixing mid-line.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
