// Package logfile is a log file that starts a new file when it gets too big.
package logfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"
)

// File writes to path. When the next write would pass maxBytes, path becomes
// path.1, path.1 becomes path.2, and so on; only keep old files are kept.
type File struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	keep     int
	f        *os.File
	size     int64
}

func Open(path string, maxBytes int64, keep int) (*File, error) {
	if maxBytes < 1 || keep < 1 {
		return nil, errors.New("log size and number of old logs must be at least 1")
	}
	l := &File{path: path, maxBytes: maxBytes, keep: keep}
	return l, l.open()
}

func (l *File) open() error {
	// 0600: the log can hold decoded messages, so only this user may read it.
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	l.f, l.size = f, info.Size()
	return nil
}

func (l *File) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil && l.size > 0 && l.size+int64(len(p)) > l.maxBytes {
		l.f.Close() // Windows cannot rename an open file
		l.f = nil
		if err := l.rotate(); err != nil {
			return 0, err
		}
	}
	if l.f == nil { // first write after a rotation, or after a failed one
		if err := l.open(); err != nil {
			return 0, err
		}
	}
	n, err := l.f.Write(p)
	l.size += int64(n)
	return n, err
}

func (l *File) rotate() error {
	for i := l.keep; i >= 1; i-- {
		from := l.path
		if i > 1 {
			from = fmt.Sprintf("%s.%d", l.path, i-1)
		}
		err := os.Rename(from, fmt.Sprintf("%s.%d", l.path, i))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}
