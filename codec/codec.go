// Package codec is the outer layer of the protocol: it rotates the bits of
// each byte and hides the bytes among random filler. On its own this is only
// obfuscation. The session package supplies the real security underneath.
//
// Frame on the wire:
//
//	0xB5 | R..R D | R..R D | R..R D | ...
//
// R is a random byte (Offset of them) and D is one real byte. The real bytes,
// in order, are: length (1) | body (1-MaxBody). Real byte i is rotated left by
// 1 + shiftKey[i % len(shiftKey)] % 7 bits.
package codec

import (
	"bufio"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/bits"
)

const (
	Magic     = 0xB5 // marks the start of a frame
	MaxBody   = 145  // small enough for an Arduino Uno to hold in RAM
	MaxOffset = 64
)

// ErrFormat means the bytes do not follow the frame format.
var ErrFormat = errors.New("unreadable frame (offset/shift_key mismatch, or not this protocol)")

// Codec is read-only after New, so goroutines can share one.
type Codec struct {
	shiftKey []byte
	offset   int
}

// New returns a Codec that puts offset random bytes before each real byte.
func New(shiftKey []byte, offset int) (*Codec, error) {
	if len(shiftKey) == 0 || len(shiftKey) > 255 {
		return nil, errors.New("shift_key must be 1-255 bytes")
	}
	if offset < 1 || offset > MaxOffset {
		return nil, fmt.Errorf("offset must be 1-%d", MaxOffset)
	}
	return &Codec{shiftKey: shiftKey, offset: offset}, nil
}

func (c *Codec) shift(i int) int {
	return 1 + int(c.shiftKey[i%len(c.shiftKey)])%7
}

// Encode wraps one body in a frame.
func (c *Codec) Encode(body []byte) ([]byte, error) {
	if len(body) < 1 || len(body) > MaxBody {
		return nil, fmt.Errorf("body is %d bytes, must be 1-%d", len(body), MaxBody)
	}
	data := append([]byte{byte(len(body))}, body...)
	stride := c.offset + 1
	frame := make([]byte, 1+len(data)*stride)
	// Fill everything with random bytes, then overwrite the real positions.
	if _, err := rand.Read(frame); err != nil {
		return nil, fmt.Errorf("random source: %w", err)
	}
	frame[0] = Magic
	for i, b := range data {
		frame[1+i*stride+c.offset] = bits.RotateLeft8(b, c.shift(i))
	}
	return frame, nil
}

// Decode reads one frame. It returns io.EOF only if the stream ends cleanly
// between frames.
func (c *Codec) Decode(r *bufio.Reader) ([]byte, error) {
	start, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	if start != Magic {
		return nil, ErrFormat
	}
	n, err := c.readReal(r, 0)
	if err != nil {
		return nil, err
	}
	if n < 1 || n > MaxBody {
		return nil, ErrFormat
	}
	body := make([]byte, n)
	for i := range body {
		if body[i], err = c.readReal(r, i+1); err != nil {
			return nil, err
		}
	}
	return body, nil
}

// readReal skips the filler, then reads and un-rotates real byte i.
func (c *Codec) readReal(r *bufio.Reader, i int) (byte, error) {
	_, err := r.Discard(c.offset)
	var b byte
	if err == nil {
		b, err = r.ReadByte()
	}
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return 0, fmt.Errorf("incomplete frame: %w", err)
	}
	return bits.RotateLeft8(b, -c.shift(i)), nil
}
