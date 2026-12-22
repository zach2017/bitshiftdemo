// Command client sends messages and waits until each one is confirmed. It sends
// its arguments as one message, or each line of standard input if there are none.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"bitshift/config"
	"bitshift/session"
)

func main() {
	log.SetFlags(0)
	addr := flag.String("addr", "127.0.0.1:9000", "receiver address")
	keys := flag.String("keys", "keys/device1.json", "device key file made by keygen")
	flag.Parse()

	dev, err := config.LoadDevice(*keys)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			log.Fatalf("%v (create keys with: go run ./cmd/keygen device1)", err)
		}
		log.Fatal(err)
	}
	c, err := dev.Codec()
	if err != nil {
		log.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", *addr, 5*time.Second)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	sess, err := session.Connect(conn, c, dev.Name, dev.Key)
	if err != nil {
		log.Fatalf("connect: %v", err)
	}

	if flag.NArg() > 0 {
		if err := sess.Send([]byte(strings.Join(flag.Args(), " "))); err != nil {
			log.Fatalf("NOT confirmed: %v", err)
		}
		fmt.Println("confirmed")
		return
	}

	fmt.Fprintln(os.Stderr, "connected; type a message and press Enter (Ctrl+D to quit; Ctrl+Z then Enter on Windows)")
	lines := make(chan string)
	go readLines(lines)
	ping := time.NewTicker(session.PingInterval)
	failed := false
	for {
		select {
		case <-ping.C:
			if err := sess.Ping(); err != nil {
				log.Fatalf("connection lost: %v", err)
			}
		case line, ok := <-lines:
			if !ok {
				if failed {
					os.Exit(1)
				}
				return
			}
			err := sess.Send([]byte(line))
			if errors.Is(err, session.ErrTooLong) {
				log.Printf("NOT sent: %v", err)
				failed = true
				continue
			}
			if err != nil {
				log.Fatalf("NOT confirmed: %q: %v", line, err)
			}
			fmt.Println("confirmed")
		}
	}
}

func readLines(lines chan<- string) {
	defer close(lines)
	r := bufio.NewReader(os.Stdin)
	for {
		line, err := r.ReadString('\n')
		if err == nil || line != "" {
			lines <- strings.TrimRight(line, "\r\n")
		}
		if err == io.EOF {
			return
		}
		if err != nil {
			log.Fatal(err)
		}
	}
}
