package main

import (
	"bytes"
	"log/slog"
	"net"
	"sort"
	"sync"
	"time"

	"bitshift/config"
)

const keyCheckInterval = 5 * time.Second

// registry holds the current keys and who is connected. It rereads the key file
// so that adding or revoking a device needs no restart, and reports every change.
type registry struct {
	path string
	sec  *slog.Logger

	mu     sync.Mutex
	cfg    *config.Server
	failed bool
	active map[string]map[net.Conn]bool
	lastIP map[string]string
}

func newRegistry(path string, sec *slog.Logger) (*registry, error) {
	cfg, err := config.LoadServer(path)
	if err == nil {
		_, err = cfg.Codec()
	}
	if err != nil {
		return nil, err
	}
	return &registry{path: path, sec: sec, cfg: cfg,
		active: map[string]map[net.Conn]bool{}, lastIP: map[string]string{}}, nil
}

func (r *registry) watch() {
	for range time.Tick(keyCheckInterval) {
		r.load()
	}
}

// load rereads the key file and disconnects devices whose key was removed or
// replaced.
func (r *registry) load() (*config.Server, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cfg, err := config.LoadServer(r.path)
	if err == nil {
		_, err = cfg.Codec()
	}
	if err != nil {
		if !r.failed { // report once, not every few seconds
			r.sec.Error("keys_unreadable", "error", err.Error())
		}
		r.failed = true
		return nil, err
	}
	r.failed = false
	if cfg.Fingerprint() == r.cfg.Fingerprint() {
		return cfg, nil
	}

	added, removed, replaced := []string{}, []string{}, []string{}
	for name, key := range cfg.Devices {
		if old, ok := r.cfg.Devices[name]; !ok {
			added = append(added, name)
		} else if !bytes.Equal(old, key) {
			replaced = append(replaced, name)
		}
	}
	for name := range r.cfg.Devices {
		if _, ok := cfg.Devices[name]; !ok {
			removed = append(removed, name)
		}
	}
	for _, l := range [][]string{added, removed, replaced} {
		sort.Strings(l)
	}
	r.sec.Warn("keys_changed", "added", added, "removed", removed, "replaced", replaced,
		"old_fingerprint", r.cfg.Fingerprint(), "fingerprint", cfg.Fingerprint())
	r.cfg = cfg
	for _, name := range append(removed, replaced...) {
		for conn := range r.active[name] {
			r.sec.Warn("revoked_disconnected", "device", name, "addr", conn.RemoteAddr().String())
			conn.Close()
		}
	}
	return cfg, nil
}

// connected records a login. It returns false if the key was revoked while the
// device was logging in.
func (r *registry) connected(device string, key []byte, conn net.Conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !bytes.Equal(r.cfg.Devices[device], key) {
		return false
	}
	addr := conn.RemoteAddr().String()
	ip, _, _ := net.SplitHostPort(addr)
	r.sec.Info("login", "device", device, "addr", addr)
	if n := len(r.active[device]); n > 0 {
		r.sec.Warn("duplicate_session", "device", device, "addr", addr, "already_open", n)
	}
	if old := r.lastIP[device]; old != "" && old != ip {
		r.sec.Warn("address_changed", "device", device, "old_ip", old, "ip", ip)
	}
	r.lastIP[device] = ip
	if r.active[device] == nil {
		r.active[device] = map[net.Conn]bool{}
	}
	r.active[device][conn] = true
	return true
}

func (r *registry) disconnected(device string, conn net.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.active[device], conn)
}
