// Package config reads and writes the key files made by cmd/keygen.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"

	"bitshift/codec"
)

const KeySize = 32

// Hex is a byte string stored as hexadecimal text.
type Hex []byte

func (h Hex) MarshalText() ([]byte, error) { return []byte(hex.EncodeToString(h)), nil }
func (h *Hex) UnmarshalText(b []byte) (err error) {
	*h, err = hex.DecodeString(string(b))
	return err
}

// Layout holds the obfuscation settings, which are the same on every device.
type Layout struct {
	Offset   int `json:"offset"`
	ShiftKey Hex `json:"shift_key"`
}

// Device is one device's file. Key is unique to that device.
type Device struct {
	Name string `json:"device"`
	Key  Hex    `json:"key"`
	Layout
}

// Server is the server's file. Deleting an entry revokes that device.
type Server struct {
	Layout
	Devices map[string]Hex `json:"devices"`
}

// Fingerprint identifies the exact contents of the file without revealing them.
// Write it down after each change you make; if it differs later, someone else
// changed the keys.
func (s *Server) Fingerprint() string {
	b, _ := json.Marshal(s) // map keys are sorted, so this is repeatable
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}

var nameRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// ValidName reports whether s can be a device name.
func ValidName(s string) bool { return nameRE.MatchString(s) && s != "server" }

func (l Layout) Codec() (*codec.Codec, error) { return codec.New(l.ShiftKey, l.Offset) }

func LoadDevice(path string) (*Device, error) {
	var d Device
	if err := load(path, &d); err != nil {
		return nil, err
	}
	if !ValidName(d.Name) || len(d.Key) != KeySize {
		return nil, fmt.Errorf("%s: invalid device name or key", path)
	}
	return &d, nil
}

func LoadServer(path string) (*Server, error) {
	var s Server
	if err := load(path, &s); err != nil {
		return nil, err
	}
	for name, key := range s.Devices {
		if !ValidName(name) || len(key) != KeySize {
			return nil, fmt.Errorf("%s: invalid name or key for device %q", path, name)
		}
	}
	return &s, nil
}

func load(path string, v any) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	// Windows does not use Unix permission bits, so this can't be checked there.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s can be read by other users; run: chmod 600 %s", path, path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// SaveJSON writes v as a private file.
func SaveJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return Save(path, append(b, '\n'))
}

// Save replaces a file in one step, so a running server never sees half of it.
func Save(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*") // created as 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
