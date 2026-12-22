// Package session provides the security of the protocol: both sides prove they
// hold the device's key, then exchange encrypted, authenticated, confirmed
// messages. See "How it works" in README.md for the byte layout.
package session

import (
	"bufio"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"bitshift/codec"
)

const (
	version   = 2 // 2 added padding
	nonceSize = 16
	tagSize   = 16

	MaxChunk   = 128 // text bytes per frame
	paddedSize = 2 + MaxChunk
	MaxMessage = 64 * 1024 // text bytes per message, after joining chunks

	HandshakeTimeout = 10 * time.Second
	AckTimeout       = 10 * time.Second
	PingInterval     = time.Minute // keep below the receiver's idle limit
)

// The first byte of every decrypted body. Everything the client sends after the
// login is padded to paddedSize: type (1) | text length (1) | text | zeros. So a
// watcher cannot tell a short text from a long one, or a text from a ping. A
// confirmation is only the type byte; there is exactly one per client frame, so
// it gives nothing away.
const (
	typeFinal = 0 // text; the message is complete
	typeMore  = 1 // text; more follows
	typePing  = 2 // no text; proves the sender is live
	typeAck   = 3 // no text; the last frame was accepted
)

var (
	ErrUnknownDevice = errors.New("unknown device")
	ErrNoProof       = errors.New("did not prove it holds the device key")

	ErrAuth     = errors.New("authentication failed: wrong key, or data was altered or replayed")
	ErrRejected = errors.New("receiver closed the connection: unknown device, mismatched key files, or receiver busy")
	ErrTooLong  = fmt.Errorf("message is longer than %d bytes", MaxMessage)
)

// Session is one authenticated connection. It is not safe for concurrent use.
type Session struct {
	Device string

	conn         net.Conn
	r            *bufio.Reader
	c            *codec.Codec
	send, recv   cipher.AEAD
	sendN, recvN uint64
}

// Connect opens a session as the named device.
func Connect(conn net.Conn, c *codec.Codec, device string, key []byte) (*Session, error) {
	s := &Session{Device: device, conn: conn, r: bufio.NewReader(conn), c: c}
	conn.SetDeadline(time.Now().Add(HandshakeTimeout))
	defer conn.SetDeadline(time.Time{})

	hello := append([]byte{version, byte(len(device))}, device...)
	hello = append(hello, randomNonce()...)
	if err := s.writeFrame(hello); err != nil {
		return nil, err
	}
	reply, err := c.Decode(s.r)
	if err != nil {
		return nil, fmt.Errorf("%w (%v)", ErrRejected, err)
	}
	if len(reply) != nonceSize+tagSize {
		return nil, codec.ErrFormat
	}
	transcript := append(hello, reply[:nonceSize]...)
	if !hmac.Equal(reply[nonceSize:], derive(key, "srv", transcript)[:tagSize]) {
		return nil, fmt.Errorf("receiver could not prove it knows this device's key: %w", ErrAuth)
	}
	if err := s.setKeys(key, transcript, "c2s", "s2c"); err != nil {
		return nil, err
	}
	// Prove to the receiver that we know the key too.
	if err := s.Ping(); err != nil {
		return nil, err
	}
	return s, nil
}

// Accept answers a Connect. lookup returns the key for a device name.
func Accept(conn net.Conn, c *codec.Codec, lookup func(string) ([]byte, bool)) (*Session, error) {
	s := &Session{conn: conn, r: bufio.NewReader(conn), c: c}
	conn.SetDeadline(time.Now().Add(HandshakeTimeout))
	defer conn.SetDeadline(time.Time{})

	hello, err := c.Decode(s.r)
	if err != nil {
		return nil, err
	}
	if len(hello) < 2 || hello[0] != version || len(hello) != 2+int(hello[1])+nonceSize {
		return nil, codec.ErrFormat
	}
	s.Device = string(hello[2 : 2+hello[1]])
	key, ok := lookup(s.Device)
	if !ok {
		return nil, fmt.Errorf("%w %q", ErrUnknownDevice, s.Device)
	}
	nonce := randomNonce()
	transcript := append(hello, nonce...)
	if err := s.writeFrame(append(nonce, derive(key, "srv", transcript)[:tagSize]...)); err != nil {
		return nil, err
	}
	if err := s.setKeys(key, transcript, "s2c", "c2s"); err != nil {
		return nil, err
	}
	// The name is only a claim until this first encrypted frame checks out.
	body, err := s.open()
	if err != nil {
		return nil, fmt.Errorf("client claiming to be %q %w: %w", s.Device, ErrNoProof, err)
	}
	if typ, _, err := unpad(body); err != nil || typ != typePing {
		return nil, codec.ErrFormat
	}
	return s, s.seal([]byte{typeAck})
}

// Send delivers one message. A nil error means the receiver confirmed it. After
// any other error except ErrTooLong the session is dead, and the message may or
// may not have been processed.
func (s *Session) Send(msg []byte) error {
	if len(msg) > MaxMessage {
		return ErrTooLong
	}
	for len(msg) > MaxChunk {
		if err := s.exchange(typeMore, msg[:MaxChunk]); err != nil {
			return err
		}
		msg = msg[MaxChunk:]
	}
	return s.exchange(typeFinal, msg)
}

// Ping keeps an idle session open and checks that the receiver is there.
func (s *Session) Ping() error { return s.exchange(typePing, nil) }

func (s *Session) exchange(typ byte, text []byte) error {
	s.conn.SetDeadline(time.Now().Add(AckTimeout))
	defer s.conn.SetDeadline(time.Time{})
	if err := s.seal(pad(typ, text)); err != nil {
		return err
	}
	body, err := s.open()
	if err != nil {
		return fmt.Errorf("no confirmation: %w", err)
	}
	if len(body) != 1 || body[0] != typeAck {
		return codec.ErrFormat
	}
	return nil
}

// Receive passes each message to handle until the connection ends, and returns
// io.EOF if it ended cleanly. A message is confirmed only after handle returns
// nil, so the sender is never told that a lost message was stored.
func (s *Session) Receive(idle time.Duration, handle func([]byte) error) error {
	var msg []byte
	for {
		s.conn.SetDeadline(time.Now().Add(idle))
		body, err := s.open()
		if err != nil {
			if errors.Is(err, io.EOF) && len(msg) > 0 {
				return errors.New("connection ended in the middle of a message; partial message discarded")
			}
			return err
		}
		typ, text, err := unpad(body)
		if err != nil {
			return err
		}
		switch typ {
		case typePing:
		case typeMore, typeFinal:
			msg = append(msg, text...)
			if len(msg) > MaxMessage {
				return ErrTooLong
			}
			if typ == typeFinal {
				if err := handle(msg); err != nil {
					return err
				}
				msg = nil
			}
		default:
			return codec.ErrFormat
		}
		if err := s.seal([]byte{typeAck}); err != nil {
			return err
		}
	}
}

func (s *Session) setKeys(key, transcript []byte, sendLabel, recvLabel string) (err error) {
	if s.send, err = chacha20poly1305.New(derive(key, sendLabel, transcript)); err != nil {
		return err
	}
	s.recv, err = chacha20poly1305.New(derive(key, recvLabel, transcript))
	return err
}

// derive makes a value that is unique to the key, the purpose and this session.
// Every label is three characters, so the inputs cannot be confused.
func derive(key []byte, label string, transcript []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(label))
	m.Write(transcript)
	return m.Sum(nil)
}

// counterNonce is safe because each session has fresh keys and each direction
// has its own. The receiver expects exactly the next number, so a frame that is
// repeated, dropped or reordered fails authentication.
func counterNonce(n *uint64) []byte {
	b := make([]byte, chacha20poly1305.NonceSize)
	binary.BigEndian.PutUint64(b[4:], *n)
	*n++
	return b
}

func pad(typ byte, text []byte) []byte {
	b := make([]byte, paddedSize)
	b[0], b[1] = typ, byte(len(text))
	copy(b[2:], text)
	return b
}

func unpad(b []byte) (typ byte, text []byte, err error) {
	if len(b) != paddedSize || b[1] > MaxChunk {
		return 0, nil, codec.ErrFormat
	}
	return b[0], b[2 : 2+int(b[1])], nil
}

func (s *Session) seal(plain []byte) error {
	return s.writeFrame(s.send.Seal(nil, counterNonce(&s.sendN), plain, nil))
}

func (s *Session) open() ([]byte, error) {
	sealed, err := s.c.Decode(s.r)
	if err != nil {
		return nil, err
	}
	body, err := s.recv.Open(nil, counterNonce(&s.recvN), sealed, nil)
	if err != nil || len(body) == 0 {
		return nil, ErrAuth
	}
	return body, nil
}

func (s *Session) writeFrame(body []byte) error {
	frame, err := s.c.Encode(body)
	if err != nil {
		return err
	}
	_, err = s.conn.Write(frame)
	return err
}

func randomNonce() []byte {
	b := make([]byte, nonceSize)
	if _, err := rand.Read(b); err != nil {
		panic(err) // no secure randomness: nothing safe can be done
	}
	return b
}
