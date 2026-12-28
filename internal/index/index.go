// Package index finds old transaction numbers on disk. It holds nothing that is
// not in the ledger files, so it can be deleted and is then built again.
//
// A file is a header and then rows of 32 bytes, sorted by number: the number,
// a short hash of its order, and its place in the ledger. Numbers begin with
// their time, so a search looks into one or two files only. Small files are
// joined into larger ones.
package index

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"

	. "corebank/internal/format"
	"corebank/internal/store"
)

const (
	rowSize  = 32
	headSize = 128
	joinAt   = 8 // files of one level that become one file of the next
)

var magic = []byte("CBX1")

// Row is one number.
type Row struct {
	ID     ID
	Digest Short
	Loc    int64
}

func (r *Row) put(b []byte) {
	copy(b, r.ID[:])
	copy(b[16:], r.Digest[:])
	binary.BigEndian.PutUint64(b[24:], uint64(r.Loc))
}

type file struct {
	f        *os.File
	path     string
	level    uint32
	rows     int64
	first    ID
	last     ID
	from, to store.Cursor // the part of the ledger it covers
	sum      Hash
}

// Index is a set of files that together cover the ledger from its start.
type Index struct {
	dir   string
	files atomic.Pointer[[]*file] // oldest first; replaced, never changed
	use   sync.RWMutex            // held while searching, so that no file closes under a search
}

// Open opens the files that fit together. Files that do not are removed: the
// ledger has the same information.
func Open(dir string) (*Index, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	names, err := filepath.Glob(filepath.Join(dir, "*"))
	if err != nil {
		return nil, err
	}
	var all []*file
	for _, n := range names {
		if f, err := open(n); err == nil {
			all = append(all, f)
		} else if ext := filepath.Ext(n); ext == ".index" || ext == ".new" {
			os.Remove(n)
		}
	}
	// A joined file and its parts can both exist after a crash: take the longest.
	slices.SortFunc(all, func(a, b *file) int {
		if a.from.Offset != b.from.Offset {
			return int(min(1, max(-1, a.from.Offset-b.from.Offset)))
		}
		return int(min(1, max(-1, b.to.Offset-a.to.Offset)))
	})
	x := &Index{dir: dir}
	var good []*file
	var end store.Cursor
	for _, f := range all {
		if f.from == short(end) {
			good, end = append(good, f), f.to
			continue
		}
		f.f.Close()
		os.Remove(f.path)
	}
	x.files.Store(&good)
	return x, nil
}

func open(path string) (*file, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	var h [headSize]byte
	x := &file{f: f, path: path}
	st, err := f.Stat()
	if err == nil {
		_, err = f.ReadAt(h[:], 0)
	}
	if err == nil {
		err = x.decode(h[:])
	}
	if err == nil && (filepath.Ext(path) != ".index" || st.Size() != headSize+x.rows*rowSize) {
		err = errors.New("not a whole index file")
	}
	if err == nil && x.rows > 0 {
		var a, b Row
		if a, err = x.row(0); err == nil {
			b, err = x.row(x.rows - 1)
		}
		x.first, x.last = a.ID, b.ID
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return x, nil
}

// The header names the part of the ledger and the hash of the rows, and ends
// with its own check value.
func (x *file) encode() []byte {
	b := make([]byte, 0, headSize)
	b = append(b, magic...)
	b = binary.BigEndian.AppendUint32(b, x.level)
	b = binary.BigEndian.AppendUint64(b, uint64(x.rows))
	b = binary.BigEndian.AppendUint64(b, uint64(x.from.Offset))
	b = binary.BigEndian.AppendUint64(b, x.from.Seq)
	b = append(b, x.to.Hash[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(x.to.Offset))
	b = binary.BigEndian.AppendUint64(b, x.to.Seq)
	b = binary.BigEndian.AppendUint64(b, uint64(x.to.UTCms))
	b = append(b, x.sum[:16]...)
	s := sha256.Sum256(b)
	return append(b, s[:headSize-len(b)]...)
}

func (x *file) decode(b []byte) error {
	const n = 4 + 4 + 8 + 16 + 32 + 24 + 16
	s := sha256.Sum256(b[:n])
	if !bytes.Equal(b[:4], magic) || !bytes.Equal(b[n:], s[:headSize-n]) {
		return errors.New("not an index file")
	}
	be := binary.BigEndian
	x.level, x.rows = be.Uint32(b[4:]), int64(be.Uint64(b[8:]))
	x.from = store.Cursor{Offset: int64(be.Uint64(b[16:])), Seq: be.Uint64(b[24:])}
	x.to = store.Cursor{Hash: Hash(b[32:64]), Offset: int64(be.Uint64(b[64:])), Seq: be.Uint64(b[72:]), UTCms: int64(be.Uint64(b[80:]))}
	copy(x.sum[:16], b[88:104])
	return nil
}

func short(c store.Cursor) store.Cursor { return store.Cursor{Offset: c.Offset, Seq: c.Seq} }

func (x *file) row(i int64) (r Row, err error) {
	var b [rowSize]byte
	if _, err = x.f.ReadAt(b[:], headSize+i*rowSize); err != nil {
		return r, err
	}
	return parse(b[:]), nil
}

func parse(b []byte) Row {
	return Row{ID(b[:16]), Short(b[16:24]), int64(binary.BigEndian.Uint64(b[24:]))}
}

// End is how far the index covers the ledger.
func (x *Index) End() (c store.Cursor) {
	if fs := *x.files.Load(); len(fs) > 0 {
		c = fs[len(fs)-1].to
	}
	return c
}

// Files is the number of index files.
func (x *Index) Files() int { return len(*x.files.Load()) }

// Find looks for a number.
func (x *Index) Find(id ID) (Row, bool, error) {
	x.use.RLock()
	defer x.use.RUnlock()
	fs := *x.files.Load()
	for i := len(fs) - 1; i >= 0; i-- {
		f := fs[i]
		if f.rows == 0 || bytes.Compare(id[:], f.first[:]) < 0 || bytes.Compare(id[:], f.last[:]) > 0 {
			continue
		}
		lo, hi := int64(0), f.rows
		for lo < hi {
			mid := (lo + hi) / 2
			r, err := f.row(mid)
			if err != nil {
				return Row{}, false, err
			}
			switch c := bytes.Compare(r.ID[:], id[:]); {
			case c == 0:
				return r, true, nil
			case c < 0:
				lo = mid + 1
			default:
				hi = mid
			}
		}
	}
	return Row{}, false, nil
}

// Add writes the numbers of the next part of the ledger, up to a cursor. It
// sorts rows in place. When it returns, they are safe on disk and can be found.
func (x *Index) Add(rows []Row, to store.Cursor) error {
	slices.SortFunc(rows, func(a, b Row) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	i := 0
	f, err := x.write(0, short(x.End()), to, int64(len(rows)), func() (Row, error) { i++; return rows[i-1], nil })
	if err != nil {
		return err
	}
	fs := append(slices.Clone(*x.files.Load()), f)
	x.files.Store(&fs)
	return x.join()
}

func (x *Index) write(level uint32, from, to store.Cursor, n int64, next func() (Row, error)) (*file, error) {
	f := &file{level: level, rows: n, from: from, to: to}
	path := filepath.Join(x.dir, fmt.Sprintf("%018d-%018d.index", from.Offset, to.Offset))
	out, err := os.OpenFile(path+".new", os.O_CREATE|os.O_TRUNC|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	defer out.Close()
	h := sha256.New()
	w := bufio.NewWriterSize(out, 1<<20)
	w.Write(make([]byte, headSize))
	both := io.MultiWriter(w, h)
	var b [rowSize]byte
	for range n {
		r, err := next()
		if err != nil {
			return nil, err
		}
		r.put(b[:])
		if _, err := both.Write(b[:]); err != nil {
			return nil, err
		}
	}
	if err := w.Flush(); err != nil {
		return nil, err
	}
	copy(f.sum[:16], h.Sum(nil))
	if _, err := out.WriteAt(f.encode(), 0); err != nil {
		return nil, err
	}
	if err := out.Sync(); err != nil {
		return nil, err
	}
	if err := out.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(path+".new", path); err != nil {
		return nil, err
	}
	if err := store.SyncDir(x.dir); err != nil {
		return nil, err
	}
	return open(path)
}

// join merges the newest files while there are enough of one level.
func (x *Index) join() error {
	for {
		fs := *x.files.Load()
		if len(fs) < joinAt {
			return nil
		}
		part := fs[len(fs)-joinAt:]
		for _, f := range part {
			if f.level != part[0].level {
				return nil
			}
		}
		var rows int64
		type source struct {
			r    *bufio.Reader
			h    io.Writer
			sum  func() []byte
			left int64
			head Row
			f    *file
		}
		var src []*source
		advance := func(s *source) error {
			if s.left == 0 {
				if !bytes.Equal(s.sum()[:16], s.f.sum[:16]) {
					return errors.New("an index file is damaged")
				}
				return io.EOF
			}
			var b [rowSize]byte
			if _, err := io.ReadFull(s.r, b[:]); err != nil {
				return err
			}
			s.h.Write(b[:])
			s.left--
			s.head = parse(b[:])
			return nil
		}
		drop := func(i int, err error) error {
			if err == io.EOF {
				src = slices.Delete(src, i, i+1)
				return nil
			}
			return err
		}
		for _, f := range part {
			rows += f.rows
			h := sha256.New()
			s := &source{r: bufio.NewReaderSize(io.NewSectionReader(f.f, headSize, f.rows*rowSize), 1<<18), h: h,
				sum: func() []byte { return h.Sum(nil) }, left: f.rows, f: f}
			src = append(src, s)
			if err := drop(len(src)-1, advance(s)); err != nil {
				return err
			}
		}
		next := func() (Row, error) {
			best := 0
			for i := range src {
				if bytes.Compare(src[i].head.ID[:], src[best].head.ID[:]) < 0 {
					best = i
				}
			}
			r := src[best].head
			return r, drop(best, advance(src[best]))
		}
		f, err := x.write(part[0].level+1, part[0].from, part[joinAt-1].to, rows, next)
		if err != nil {
			return err
		}
		done := append(slices.Clone(fs[:len(fs)-joinAt]), f)
		x.files.Store(&done)
		x.use.Lock() // searches that began with the old list are done now
		for _, p := range part {
			p.f.Close()
			os.Remove(p.path)
		}
		x.use.Unlock()
	}
}

// Close closes all files.
func (x *Index) Close() {
	for _, f := range *x.files.Load() {
		f.f.Close()
	}
}
