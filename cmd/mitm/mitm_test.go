package main

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"bitshift/codec"
	"bitshift/session"
)

var (
	key      = bytes.Repeat([]byte{7}, 32)
	shiftKey = []byte("sixteen byte key")
)

// through starts a server and the relay, and returns a client connection. The
// returned func closes it and gives everything the proxy printed.
func through(t *testing.T, opt options, serve func(net.Conn)) (net.Conn, func() string) {
	t.Helper()
	listen := func() net.Listener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		return ln
	}
	srv, prox := listen(), listen()
	go func() {
		if c, err := srv.Accept(); err == nil {
			serve(c)
			c.Close()
		}
	}()
	var out bytes.Buffer
	done := make(chan struct{})
	go func() {
		defer close(done)
		if c, err := prox.Accept(); err == nil {
			relay(c, srv.Addr().String(), newObserver(&out, 1, opt))
		}
	}()
	c, err := net.Dial("tcp", prox.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return c, func() string { c.Close(); <-done; return out.String() }
}

func TestWhatEachAttackerSees(t *testing.T) {
	const secret = "relay=ON code 4711"
	long := strings.Repeat("long text ", 100)
	wrong := bytes.Repeat([]byte{8}, 32)
	for name, tc := range map[string]struct {
		opt       options
		want, not []string
	}{
		"nothing":   {options{full: true}, []string{"offset = 5", "cannot tell which", "name is 4 characters", "NOT visible"}, []string{secret, `"pump"`}},
		"layout":    {options{shiftKey: shiftKey}, []string{`"pump"`, "still encrypted", "NOT visible"}, []string{secret}},
		"key":       {options{shiftKey: shiftKey, key: key}, []string{secret, "MESSAGE TEXT: visible"}, []string{"NOT visible"}},
		"wrong key": {options{shiftKey: shiftKey, key: wrong}, []string{"does not open it", "NOT visible"}, []string{secret}},
	} {
		t.Run(name, func(t *testing.T) {
			c, err := codec.New(shiftKey, 5)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			conn, output := through(t, tc.opt, func(sc net.Conn) {
				s, err := session.Accept(sc, c, func(string) ([]byte, bool) { return key, true })
				if err != nil {
					t.Error(err)
					return
				}
				s.Receive(5*time.Second, func(m []byte) error { got = append(got, string(m)); return nil })
			})
			s, err := session.Connect(conn, c, "pump", key)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range []string{secret, long, ""} {
				if err := s.Send([]byte(m)); err != nil {
					t.Fatal(err)
				}
			}
			out := output()
			if strings.Join(got, "|") != secret+"|"+long+"|" {
				t.Errorf("server got %q", got)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("output lacks %q", w)
				}
			}
			for _, n := range tc.not {
				if strings.Contains(out, n) {
					t.Errorf("output contains %q", n)
				}
			}
			if strings.Contains(out, "!!") {
				t.Error("lost track of the frames")
			}
		})
	}
}

// Any bytes at all, this protocol or not, must pass through unchanged.
func TestBytesPassUnchanged(t *testing.T) {
	want := make([]byte, 1<<20)
	rand.Read(want)
	want[0] = magic
	conn, output := through(t, options{}, func(c net.Conn) { io.Copy(c, c) })
	go func() {
		conn.Write(want)
		conn.(*net.TCPConn).CloseWrite()
	}()
	got, err := io.ReadAll(conn)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("got %d bytes, %v", len(got), err)
	}
	output()
}
