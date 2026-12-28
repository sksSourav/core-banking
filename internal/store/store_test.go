package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, path string, batches int) {
	l, _, err := Open(path, 1, func(*Batch) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	for i := range batches {
		l.Add(RecEntry, []byte{byte(i), 1, 2, 3})
		l.Add(RecExpired, []byte{byte(i)})
		if err := l.Commit(int64(i)); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
}

func count(path string) (int, string, error) {
	n := 0
	l, torn, err := Open(path, 1, func(*Batch) error { n++; return nil })
	if err == nil {
		l.Close()
	}
	return n, torn, err
}

// A crash can cut the last write anywhere. The batches before it must stay.
func TestTornAtEveryByte(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "log")
	write(t, path, 3)
	full, _ := os.ReadFile(path)
	size := len(full) / 3
	for cut := range len(full) + 1 {
		os.WriteFile(path, full[:cut], 0o600)
		n, torn, err := count(path)
		if err != nil || n != cut/size || (torn != "") != (cut%size != 0) {
			t.Fatalf("cut at %d: %d batches, torn %q, %v", cut, n, torn, err)
		}
		if torn != "" {
			side, _ := os.ReadFile(torn)
			if string(side) != string(full[cut/size*size:cut]) {
				t.Fatal("the cut part was not kept")
			}
			os.Remove(torn)
		}
		write(t, path, 0)
	}
}

// A changed byte before the last batch must stop the log from opening.
func TestEveryChangedByte(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	write(t, path, 3)
	full, _ := os.ReadFile(path)
	size := len(full) / 3
	for i := range full {
		b := append([]byte{}, full...)
		b[i] ^= 0x40
		os.WriteFile(path, b, 0o600)
		n, torn, err := count(path)
		var d *Damage
		if i < 2*size {
			if !errors.As(err, &d) {
				t.Fatalf("change at %d not seen: %d batches, %v", i, n, err)
			}
		} else if err != nil || n != 2 || torn == "" {
			t.Fatalf("change in the last batch at %d: %d batches, %v", i, n, err)
		}
	}
}

type badDisk struct {
	File
	failSync bool
}

func (b badDisk) Write(p []byte) (int, error) {
	if b.failSync {
		return b.File.Write(p)
	}
	n, _ := b.File.Write(p[:len(p)/2])
	return n, errors.New("disk full")
}
func (b badDisk) Sync() error { return errors.New("sync failed") }

func TestDiskFailureStopsTheLog(t *testing.T) {
	for _, failSync := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "log")
		write(t, path, 2)
		l, _, _ := Open(path, 1, func(*Batch) error { return nil })
		good := l.F
		l.F = badDisk{good, failSync}
		l.Add(RecEntry, []byte("x"))
		if l.Commit(9) == nil {
			t.Fatal("a failed write was confirmed")
		}
		l.F = good // even if the disk works again
		if l.Commit(9) == nil {
			t.Fatal("the log went on after a disk error")
		}
		l.Close()
		if n, _, err := count(path); err != nil || n < 2 {
			t.Fatal("confirmed batches lost", n, err)
		}
	}
}
