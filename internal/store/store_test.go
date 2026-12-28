package store

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	. "corebank/internal/format"
)

func write(t *testing.T, path string, batches int) {
	l, _, err := Open(path, 1, Cursor{}, func(*Batch) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	for i := range batches {
		l.Add(RecOrder, []byte{byte(i), 1, 2, 3})
		l.Add(RecEnded, []byte{byte(i)})
		if err := l.Commit(int64(i), nil); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
}

func count(path string) (int, string, error) {
	n := 0
	l, torn, err := Open(path, 1, Cursor{}, func(*Batch) error { n++; return nil })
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
	full, _ := os.ReadFile(segmentPath(path, 0))
	size := len(full) / 3
	for cut := range len(full) + 1 {
		os.WriteFile(segmentPath(path, 0), full[:cut], 0o600)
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
	full, _ := os.ReadFile(segmentPath(path, 0))
	size := len(full) / 3
	for i := range full {
		b := append([]byte{}, full...)
		b[i] ^= 0x40
		os.WriteFile(segmentPath(path, 0), b, 0o600)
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
		l, _, _ := Open(path, 1, Cursor{}, func(*Batch) error { return nil })
		good := l.f
		l.f = badDisk{good, failSync}
		l.Add(RecOrder, []byte("x"))
		if l.Commit(9, nil) == nil {
			t.Fatal("a failed write was confirmed")
		}
		l.f = good // even if the disk works again
		if l.Commit(9, nil) == nil {
			t.Fatal("the log went on after a disk error")
		}
		l.Close()
		if n, _, err := count(path); err != nil || n < 2 {
			t.Fatal("confirmed batches lost", n, err)
		}
	}
}

func TestManyFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	l, _, err := Open(path, 1, Cursor{}, func(*Batch) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	l.Limit = 2000
	var locs []int64
	var marks []Cursor
	previous := int64(0)
	for i := range 50 {
		e := Entry{Txn: ID{byte(i + 1)}, Account: MakeAccountNo(5), Position: uint64(i + 1), Direction: Debit}
		var b [EntrySize]byte
		e.Encode(&b)
		previous = l.AddEntry(&b, previous)
		if x, ok := l.OwnEntry(previous); !ok || x != e {
			t.Fatal("an entry of the open batch was not found")
		}
		if _, _, _, err := l.Entry(previous); err == nil {
			t.Fatal("an entry was readable before it was saved")
		}
		locs, marks = append(locs, previous), append(marks, l.Head())
		if err := l.Commit(int64(i), nil); err != nil {
			t.Fatal(err)
		}
	}
	if l.Files() < 5 {
		t.Fatal("files were not sealed", l.Files())
	}
	check := func(l *Log) {
		t.Helper()
		for i, loc := range locs {
			e, _, p, err := l.Entry(loc)
			if err != nil || e.Position != uint64(i+1) || (i > 0 && p != locs[i-1]) {
				t.Fatal("entry", i, err)
			}
			if _, _, _, err := l.Entry(loc + 1); err == nil {
				t.Fatal("a wrong place gave an entry")
			}
		}
	}
	check(l)
	l.Close()
	for i, m := range marks { // reading can begin between any two batches
		n := 0
		l, torn, err := Open(path, 1, m, func(*Batch) error { n++; return nil })
		if err != nil || torn != "" || n != 50-i {
			t.Fatal(i, n, torn, err)
		}
		check(l)
		l.Close()
	}
	segs, _ := segments(path)
	st, _ := os.Stat(segs[1].path)
	if st.Mode().Perm()&0o200 != 0 {
		t.Error("a sealed file can still be written")
	}
	// Damage in a sealed file, a shorter one, and a missing one.
	data, _ := os.ReadFile(segs[2].path)
	put := func(b []byte) { os.Chmod(segs[2].path, 0o600); os.WriteFile(segs[2].path, b, 0o600) }
	var d *Damage
	bad := append([]byte{}, data...)
	bad[len(bad)-1] ^= 1
	for name, b := range map[string][]byte{"changed": bad, "shorter": data[:len(data)-1]} {
		put(b)
		if _, _, err := count(path); !errors.As(err, &d) {
			t.Error(name, "sealed file was accepted:", err)
		}
	}
	os.Remove(segs[2].path)
	if _, _, err := count(path); !errors.As(err, &d) {
		t.Error("a missing file was accepted:", err)
	}
}

type slowClose struct{ File }

func (f slowClose) Close() error {
	err := f.File.Close()
	time.Sleep(time.Millisecond)
	return err
}

// Entries can be read at every moment, also while a full file is replaced.
func TestReadWhileSealing(t *testing.T) {
	l, _, err := Open(filepath.Join(t.TempDir(), "ledger"), 1, Cursor{}, func(*Batch) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.Limit = 1200 // three batches fill a file
	l.Use(func(f File) File { return slowClose{f} })
	var newest atomic.Int64
	done := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
				}
				if loc := newest.Load(); loc > 0 {
					if _, _, _, err := l.Entry(loc); err != nil {
						t.Error(err)
						return
					}
				}
			}
		}()
	}
	var e [EntrySize]byte
	(&Entry{Position: 1}).Encode(&e)
	for i := range 300 {
		loc := l.AddEntry(&e, 0)
		if err := l.Commit(int64(i), nil); err != nil {
			t.Fatal(err)
		}
		newest.Store(loc)
	}
	close(done)
	wg.Wait()
}

// A copy takes over batches from another log, finds where the two differ, and
// removes its own end.
func TestAppendAndCut(t *testing.T) {
	open := func(dir string) *Log {
		l, _, err := Open(dir, 1, Cursor{}, func(*Batch) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		l.Limit = 400
		return l
	}
	dir := t.TempDir()
	a, b := open(filepath.Join(dir, "a")), open(filepath.Join(dir, "b"))
	add := func(l *Log, now int64, text string) Cursor {
		l.Add(9, []byte(text))
		if err := l.Commit(now, nil); err != nil {
			t.Fatal(err)
		}
		return l.Head()
	}
	var ends []Cursor
	for i := range 20 {
		ends = append(ends, add(a, int64(i), "the same everywhere"))
	}
	for at := (Cursor{}); at != a.Head(); {
		data, to, err := a.Batches(at, 500)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Append(data, func(*Batch) error { return nil }); err != nil || b.Head() != to {
			t.Fatal(err, b.Head(), to)
		}
		at = to
	}
	fork := b.Head()
	add(a, 30, "one")
	other := add(b, 30, "two")
	for i := range 9 {
		add(b, int64(40+i), "more of two")
	}
	for _, c := range ends {
		if !b.Has(c) {
			t.Error("a common batch was not found")
		}
	}
	x := ends[3]
	x.Hash[0] ^= 1
	if a.Has(other) || b.Has(a.Head()) || a.Has(x) || a.Has(Cursor{Offset: 7}) || !a.Has(Cursor{}) {
		t.Error("different histories were taken for the same")
	}
	if err := b.Cut(fork); err != nil {
		t.Fatal(err)
	}
	b = open(filepath.Join(dir, "b"))
	if b.Head() != fork {
		t.Fatal("cut at the wrong place", b.Head(), fork)
	}
	data, _, err := a.Batches(fork, 1)
	if err != nil {
		t.Fatal(err)
	}
	data[70] ^= 1
	if b.Append(data, func(*Batch) error { return nil }) == nil {
		t.Error("a damaged batch was saved")
	}
	b.Close()
	a.Close()
}
