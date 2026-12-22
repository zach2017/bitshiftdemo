package main

import (
	"bytes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"math/bits"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// Public facts about the protocol. An attacker can read the source code, so
// only the keys and settings count as secrets.
const (
	magic     = 0xB5
	nonceSize = 16
	tagSize   = 16
	replyBody = nonceSize + tagSize // the server's first frame is always this long
	padded    = 130                 // every client frame after the login: type, length, text, zeros
)

type direction int

const (
	fromClient direction = iota
	fromServer
)

func (d direction) String() string {
	return [...]string{"client --> server", "server --> client"}[d]
}

type options struct {
	full     bool
	shiftKey []byte // nil = not known
	key      []byte // nil = not known
}

// observer analyses a copy of one connection's bytes.
type observer struct {
	mu   sync.Mutex
	out  io.Writer
	id   int
	opt  options
	t0   time.Time
	buf  [2][]byte // bytes not yet split into frames
	sent [2]int    // total bytes
	last time.Time

	solved, broken bool
	stride         int  // offset + 1, worked out from the traffic
	lenShift       int  // rotation of every length byte, worked out too
	wrongKey       bool // the supplied key does not fit this device
	clientFrames   int
	aead           [2]cipher.AEAD
	count          [2]uint64
	nameInfo       string
}

func newObserver(out io.Writer, id int, opt options) *observer {
	now := time.Now()
	return &observer{out: out, id: id, opt: opt, t0: now, last: now}
}

func (o *observer) printf(format string, a ...any) {
	fmt.Fprintf(o.out, "#%d %s", o.id, fmt.Sprintf(format, a...))
}

func (o *observer) start(client, server net.Addr) {
	o.printf("===== connection: client %s, server %s\n", client, server)
}

// saw is called with every chunk of bytes, just before it is passed on.
func (o *observer) saw(d direction, p []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := time.Now()
	o.sent[d] += len(p)

	// Client and server take turns, so the client's second turn means that the
	// first frame from each side is complete.
	if !o.solved && !o.broken && d == fromClient && len(o.buf[fromServer]) > 0 {
		o.solve()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n#%d %s  %d raw bytes, %v after the previous\n", o.id, d, len(p), now.Sub(o.last).Round(100*time.Microsecond))
	dump(&b, p, o.opt.full)
	io.WriteString(o.out, b.String())
	o.last = now
	if o.broken {
		return
	}
	o.buf[d] = append(o.buf[d], p...)
	if o.solved {
		o.frames(d)
	}
}

// solve works out the offset from sizes alone. The server's first body is
// always 32 bytes, so its frame is 1 + 33*(offset+1) bytes long. Nothing secret
// is needed.
func (o *observer) solve() {
	hello, reply := o.buf[fromClient], o.buf[fromServer]
	o.buf = [2][]byte{}
	stride := (len(reply) - 1) / (replyBody + 1)
	if stride < 2 || (len(reply)-1)%(replyBody+1) != 0 || reply[0] != magic ||
		hello[0] != magic || (len(hello)-1)%stride != 0 {
		o.broken = true
		o.printf("  !! not this protocol; showing raw bytes only\n")
		return
	}
	o.stride = stride
	// The length byte must read 32, which shows how far it was rotated.
	for s := 1; s <= 7; s++ {
		if bits.RotateLeft8(replyBody, s) == real(reply, stride)[0] {
			o.lenShift = s
		}
	}
	h := real(hello, stride)
	nameLen := len(h) - 1 - 2 - nonceSize
	if o.lenShift == 0 || nameLen < 1 || int(bits.RotateLeft8(h[0], -o.lenShift)) != len(h)-1 {
		o.broken = true
		o.printf("  !! not this protocol; showing raw bytes only\n")
		return
	}
	o.solved = true

	o.printf("  ** WORKED OUT from sizes alone: offset = %d (first reply is always 33 real bytes; %d = 1 + 33 x %d)\n",
		stride-1, len(reply), stride)
	o.printf("  ** so the random filler can be thrown away: %d of the %d bytes so far\n",
		len(hello)+len(reply)-2-len(h)-replyBody-1, len(hello)+len(reply))

	if o.opt.shiftKey == nil {
		o.nameInfo = fmt.Sprintf("name is %d characters: %s", nameLen, candidates(h[3:3+nameLen]))
		o.printf("  ** device %s\n", o.nameInfo)
		return
	}
	body := o.unrotate(h)
	o.nameInfo = fmt.Sprintf("name is %q", body[2:2+nameLen])
	o.printf("  ** device %s (read using the shift key)\n", o.nameInfo)
	if o.opt.key != nil {
		transcript := append(bytes.Clone(body), o.unrotate(real(reply, stride))[:nonceSize]...)
		o.aead[fromClient] = newAEAD(o.opt.key, "c2s", transcript)
		o.aead[fromServer] = newAEAD(o.opt.key, "s2c", transcript)
	}
}

// frames splits the stream using the length byte and describes each frame.
func (o *observer) frames(d direction) {
	for len(o.buf[d]) > o.stride {
		b := o.buf[d]
		n := int(bits.RotateLeft8(b[o.stride], -o.lenShift))
		if b[0] != magic || n != bodySize(d) {
			o.broken = true
			o.printf("  !! lost track of the frames; showing raw bytes only\n")
			return
		}
		size := 1 + (n+1)*o.stride
		if len(b) < size {
			return
		}
		o.describe(d, real(b[:size], o.stride))
		o.buf[d] = b[size:]
	}
}

func (o *observer) describe(d direction, r []byte) {
	seq := o.count[d]
	o.count[d]++
	if d == fromServer {
		o.printf("  -> confirmation\n")
		return
	}
	o.clientFrames++
	if seq == 0 {
		o.printf("  -> login proof (always the client's second frame)\n")
		return
	}
	o.printf("  -> a ping, or 0-128 bytes of text: cannot tell which, they are all this size\n")
	if o.opt.shiftKey == nil {
		return
	}
	body := o.unrotate(r)
	if o.opt.key == nil {
		o.printf("     filler and rotation removed, still encrypted: %x\n", body[:padded])
		return
	}
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint64(nonce[4:], seq)
	plain, err := o.aead[d].Open(nil, nonce, body, nil)
	if err != nil {
		o.wrongKey = true
		o.printf("     this key does not open it (another device's key?)\n")
		return
	}
	if plain[0] == 2 {
		o.printf("     DECRYPTED with the stolen key: a ping\n")
		return
	}
	o.printf("     DECRYPTED with the stolen key: %q\n", plain[2:2+int(plain[1])])
}

func (o *observer) finish() {
	o.mu.Lock()
	defer o.mu.Unlock()
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, "#%d   "+format+"\n", append([]any{o.id}, a...)...) }
	fmt.Fprintf(&b, "\n#%d ===== closed. What the proxy could see:\n", o.id)
	line("addresses, timing, and size: %d bytes to the server, %d back, over %v",
		o.sent[fromClient], o.sent[fromServer], time.Since(o.t0).Round(time.Millisecond))
	if !o.solved {
		line("login did not complete, so nothing more was worked out")
	} else {
		line("offset: %d", o.stride-1)
		line("device %s", o.nameInfo)
		line("%d frame(s) after the login, each a ping or up to 128 bytes of text", max(o.clientFrames-1, 0))
		if o.opt.key != nil && !o.wrongKey {
			line("MESSAGE TEXT: visible, because this device's key was stolen")
		} else {
			line("message text and its length: NOT visible")
			line("device key: NOT visible (it is never sent)")
		}
	}
	io.WriteString(o.out, b.String())
}

func bodySize(d direction) int {
	if d == fromServer {
		return 1 + tagSize
	}
	return padded + tagSize
}

// real drops the start byte and filler, leaving the length byte and body.
func real(frame []byte, stride int) []byte {
	var r []byte
	for i := stride; i < len(frame); i += stride {
		r = append(r, frame[i])
	}
	return r
}

// unrotate undoes the bit rotation and drops the length byte.
func (o *observer) unrotate(r []byte) []byte {
	body := make([]byte, len(r)-1)
	for i := range body {
		body[i] = bits.RotateLeft8(r[i+1], -(1 + int(o.opt.shiftKey[(i+1)%len(o.opt.shiftKey)])%7))
	}
	return body
}

// candidates lists what each rotated character could have been. Rotation has
// only 7 settings, and names use few symbols, so little is hidden.
func candidates(rotated []byte) string {
	var b strings.Builder
	for _, c := range rotated {
		b.WriteByte('[')
		seen := map[byte]bool{}
		for s := 1; s <= 7; s++ {
			p := bits.RotateLeft8(c, -s)
			ok := p >= 'a' && p <= 'z' || p >= 'A' && p <= 'Z' || p >= '0' && p <= '9' || p == '-' || p == '_'
			if ok && !seen[p] {
				seen[p] = true
				b.WriteByte(p)
			}
		}
		b.WriteByte(']')
	}
	return b.String()
}

func newAEAD(key []byte, label string, transcript []byte) cipher.AEAD {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(label))
	m.Write(transcript)
	a, err := chacha20poly1305.New(m.Sum(nil))
	if err != nil {
		panic(err) // impossible: the key is always 32 bytes
	}
	return a
}

// dump prints bytes as hex and as bits, 8 to a row.
func dump(w io.Writer, p []byte, full bool) {
	const preview = 32
	show := p
	if !full && len(p) > preview {
		show = p[:preview]
	}
	for i := 0; i < len(show); i += 8 {
		row := show[i:min(i+8, len(show))]
		bin := fmt.Sprintf("%08b", row)
		fmt.Fprintf(w, "    %04x  %-23x  %s\n", i, spaced(row), bin[1:len(bin)-1])
	}
	if len(show) < len(p) {
		fmt.Fprintf(w, "    ... %d more bytes (-full shows all)\n", len(p)-len(show))
	}
}

// spaced makes %x put a space between bytes.
type spaced []byte

func (s spaced) Format(f fmt.State, _ rune) {
	t := fmt.Sprintf("% x", []byte(s))
	w, _ := f.Width()
	fmt.Fprintf(f, "%-*s", w, t)
}
