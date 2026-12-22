package session

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"bitshift/codec"
)

var (
	testKey  = bytes.Repeat([]byte{0x42}, 32)
	testC, _ = codec.New([]byte("shift key"), 3)
)

func lookup(name string) ([]byte, bool) { return testKey, name == "dev" }

type result struct {
	msgs []string
	err  error
}

// serve runs a receiver on one end of a connection and reports what it got.
func serve(conn net.Conn, handle func([]byte) error) <-chan result {
	done := make(chan result, 1)
	go func() {
		defer conn.Close()
		var r result
		s, err := Accept(conn, testC, lookup)
		if err == nil {
			err = s.Receive(2*time.Second, func(m []byte) error {
				if handle != nil {
					if err := handle(m); err != nil {
						return err
					}
				}
				r.msgs = append(r.msgs, string(m))
				return nil
			})
		}
		r.err = err
		done <- r
	}()
	return done
}

func pair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err = ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

// tap records each Write, which is exactly one frame, and can alter it.
type tap struct {
	net.Conn
	frames [][]byte
	edit   func(i int, frame []byte)
}

func (c *tap) Write(p []byte) (int, error) {
	p = bytes.Clone(p)
	if c.edit != nil {
		c.edit(len(c.frames), p)
	}
	c.frames = append(c.frames, p)
	return c.Conn.Write(p)
}

func TestMessages(t *testing.T) {
	want := []string{"hello", "", strings.Repeat("é世🙂", 300), strings.Repeat("x", MaxChunk),
		strings.Repeat("y", MaxChunk+1), strings.Repeat("z", MaxMessage)}
	a, b := pair(t)
	done := serve(b, nil)
	s, err := Connect(a, testC, "dev", testKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range want {
		if err := s.Send([]byte(m)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Ping(); err != nil {
		t.Fatal(err)
	}
	if err := s.Send(make([]byte, MaxMessage+1)); err != ErrTooLong {
		t.Fatalf("too long: %v", err)
	}
	a.Close()
	r := <-done
	if r.err != io.EOF || strings.Join(r.msgs, "|") != strings.Join(want, "|") {
		t.Fatalf("err %v, %d messages", r.err, len(r.msgs))
	}
}

// Every bit of the key matters: flipping any one is refused immediately.
func TestAnyWrongKeyBitIsRefused(t *testing.T) {
	for bit := 0; bit < 256; bit++ {
		k := bytes.Clone(testKey)
		k[bit/8] ^= 1 << (bit % 8)
		a, b := pair(t)
		serve(b, nil)
		if _, err := Connect(a, testC, "dev", k); !errors.Is(err, ErrAuth) {
			t.Fatalf("bit %d: %v", bit, err)
		}
		a.Close()
	}
}

func TestMismatchFailsFast(t *testing.T) {
	other, _ := codec.New([]byte("shift key"), 2)
	for name, connect := range map[string]func(net.Conn) error{
		"unknown device": func(c net.Conn) error { _, err := Connect(c, testC, "nobody", testKey); return err },
		"smaller offset": func(c net.Conn) error { _, err := Connect(c, other, "dev", testKey); return err },
	} {
		a, b := pair(t)
		serve(b, nil)
		start := time.Now()
		if err := connect(a); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if d := time.Since(start); d > HandshakeTimeout+2*time.Second {
			t.Errorf("%s: took %v", name, d)
		}
	}
}

// An attacker who changes any real byte of a message frame is always caught.
func TestTamperingIsDetected(t *testing.T) {
	const stride = 4 // offset 3 + 1
	for i := 0; i < paddedSize+tagSize; i++ {
		a, b := pair(t)
		done := serve(b, nil)
		c := &tap{Conn: a, edit: func(n int, f []byte) {
			if n == 2 { // 0 = hello, 1 = ping, 2 = the message
				f[1+(i+1)*stride+3] ^= 0x10
			}
		}}
		s, err := Connect(c, testC, "dev", testKey)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Send([]byte("open")); err == nil {
			t.Fatalf("byte %d: altered message was confirmed", i)
		}
		if r := <-done; len(r.msgs) != 0 || !errors.Is(r.err, ErrAuth) {
			t.Fatalf("byte %d: %v %v", i, r.msgs, r.err)
		}
	}
}

// Sending a recording of a whole session, or one frame twice, does nothing.
func TestReplayIsRefused(t *testing.T) {
	a, b := pair(t)
	done := serve(b, nil)
	c := &tap{Conn: a}
	s, err := Connect(c, testC, "dev", testKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Send([]byte("open")); err != nil {
		t.Fatal(err)
	}
	c.Conn.Write(c.frames[2]) // the same message again, in the same session
	if r := <-done; len(r.msgs) != 1 || !errors.Is(r.err, ErrAuth) {
		t.Fatalf("same session: %v %v", r.msgs, r.err)
	}

	a2, b2 := pair(t)
	done = serve(b2, nil)
	a2.Write(bytes.Join(c.frames, nil))
	if r := <-done; len(r.msgs) != 0 || !errors.Is(r.err, ErrAuth) {
		t.Fatalf("new session: %v %v", r.msgs, r.err)
	}
}

func TestNoConfirmationIfNotStored(t *testing.T) {
	a, b := pair(t)
	serve(b, func([]byte) error { return errors.New("disk full") })
	s, err := Connect(a, testC, "dev", testKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Send([]byte("hello")); err == nil {
		t.Fatal("message was confirmed although it was not stored")
	}
}

// Frames must be the same size whatever they carry.
func TestLengthIsHidden(t *testing.T) {
	a, b := pair(t)
	serve(b, nil)
	c := &tap{Conn: a}
	s, err := Connect(c, testC, "dev", testKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"", "ON", "OFF", strings.Repeat("x", MaxChunk)} {
		if err := s.Send([]byte(m)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Ping(); err != nil {
		t.Fatal(err)
	}
	for i, f := range c.frames[1:] { // after the hello
		if len(f) != len(c.frames[1]) {
			t.Fatalf("frame %d is %d bytes, others are %d", i+1, len(f), len(c.frames[1]))
		}
	}
}

// The attack that broke the first version: find the columns where one bit is
// always 0 (as in ASCII text). It must now find nothing.
func TestPatternAttackFindsNothing(t *testing.T) {
	a, b := pair(t)
	serve(b, nil)
	c := &tap{Conn: a}
	s, err := Connect(c, testC, "dev", testKey)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 300; i++ {
		if err := s.Send([]byte("the very same ASCII text every single time")); err != nil {
			t.Fatal(err)
		}
	}
	frames := c.frames[2:]
	for col := 1 + 4; col < len(frames[0]); col++ { // skip start byte and length
		and, or := byte(0xFF), byte(0)
		for _, f := range frames {
			and &= f[col]
			or |= f[col]
		}
		if and != 0 || or != 0xFF {
			t.Fatalf("column %d has a constant bit", col)
		}
	}
}
