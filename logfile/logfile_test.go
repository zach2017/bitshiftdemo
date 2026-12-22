package logfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRotation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.log")
	l, err := Open(p, 10, 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"aaaaaa\n", "bbbbbb\n", "cccccc\n", "dddddd\n", "ee\n"} {
		if _, err := l.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]string{p: "dddddd\nee\n", p + ".1": "cccccc\n", p + ".2": "bbbbbb\n"} {
		if got, _ := os.ReadFile(name); string(got) != want {
			t.Errorf("%s: got %q, want %q", filepath.Base(name), got, want)
		}
	}
	if _, err := os.Stat(p + ".3"); err == nil {
		t.Error("kept too many files")
	}
}
