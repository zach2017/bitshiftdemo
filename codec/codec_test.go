package codec

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"testing"
)

func reader(b []byte) *bufio.Reader { return bufio.NewReader(bytes.NewReader(b)) }

func TestRoundTrip(t *testing.T) {
	big := make([]byte, MaxBody)
	for i := range big {
		big[i] = byte(i * 7)
	}
	for _, offset := range []int{1, 3, MaxOffset} {
		c, err := New([]byte("any shift key"), offset)
		if err != nil {
			t.Fatal(err)
		}
		var stream []byte
		bodies := [][]byte{{0}, {Magic, Magic}, []byte("hello"), big}
		for _, b := range bodies {
			f, err := c.Encode(b)
			if err != nil {
				t.Fatal(err)
			}
			if want := 1 + (len(b)+1)*(offset+1); len(f) != want {
				t.Fatalf("frame is %d bytes, want %d", len(f), want)
			}
			stream = append(stream, f...)
		}
		r := reader(stream)
		for _, want := range bodies {
			if got, err := c.Decode(r); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("got %x, %v; want %x", got, err, want)
			}
		}
		if _, err := c.Decode(r); err != io.EOF {
			t.Fatalf("got %v, want io.EOF", err)
		}
	}
}

func TestRejects(t *testing.T) {
	c, _ := New([]byte("any shift key"), 3)
	f, _ := c.Encode([]byte("hello"))
	if _, err := c.Decode(reader(f[:len(f)-1])); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("truncated: %v", err)
	}
	if _, err := c.Decode(reader([]byte("GET / HTTP/1.1"))); !errors.Is(err, ErrFormat) {
		t.Errorf("wrong protocol: %v", err)
	}
	for _, n := range []int{0, MaxBody + 1} {
		if _, err := c.Encode(make([]byte, n)); err == nil {
			t.Errorf("body of %d bytes accepted", n)
		}
	}
	for _, off := range []int{-1, 0, MaxOffset + 1} {
		if _, err := New([]byte("k"), off); err == nil {
			t.Errorf("offset %d accepted", off)
		}
	}
}

func FuzzDecode(f *testing.F) {
	c, _ := New([]byte("any shift key"), 3)
	seed, _ := c.Encode([]byte("seed"))
	f.Add(seed)
	f.Fuzz(func(t *testing.T, b []byte) { c.Decode(reader(b)) }) // must not panic
}
