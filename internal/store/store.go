// Package store keeps one shard's ledger files. Together they are one long log
// that only grows; it is cut into files, and a full file is sealed and never
// written again.
//
// A file is a row of batches. Each batch is
//
//	header 64 bytes: "CBL2", record count, sequence, UTC ms, body length, shard, previous batch hash
//	body: records, each with a type byte and a 4-byte length
//	hash 32 bytes: SHA-256 of header and body
//
// A batch is confirmed only after it was synced to disk. A place ("loc") is the
// position of a record in the whole log; a file is named after its first place.
package store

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
	"strconv"
	"strings"
	"sync"

	. "corebank/internal/format"
)

const (
	headerSize = 64
	hashSize   = 32
	recHeader  = 5
	MaxBody    = 32 << 20

	RecGenesis = 1 // JSON
	RecOrder   = 2 // signed order, for everything but simple payments
	RecEntry   = 3 // place of the account's entry before it (8 bytes), then the 256-byte entry
	RecEnded   = 4 // a hold was completed, released or expired
	RecPay     = 5 // proof of a payment; the rest of the order is in the debit entry after it
	RecLeader  = 6 // a server began to lead: term (8 bytes), number of the server (4 bytes)
	RecSeal    = 7 // every copy signs a checkpoint after this batch: its number (8 bytes)

	entryData = 8 + EntrySize

	// EntryStep is the distance between a debit and the credit after it.
	EntryStep = recHeader + entryData

	// SegmentSize is the size at which a file is sealed.
	SegmentSize = 1 << 30
)

var magic = []byte("CBL2")

// Cursor is a place between two batches, with what is needed to go on from it.
type Cursor struct {
	Offset int64
	Seq    uint64
	UTCms  int64
	Hash   Hash
}

// Batch is one decoded batch. Records point into its body.
type Batch struct {
	Seq      uint64
	UTCms    int64
	Shard    uint32
	Previous Hash
	Hash     Hash
	Offset   int64
	End      Cursor // the place after this batch
	Records  []Record
}

// Record is one item of a batch.
type Record struct {
	Type byte
	Data []byte
	Loc  int64
}

// Entry splits an entry record.
func (r *Record) Entry() (previous int64, entry []byte, err error) {
	if r.Type != RecEntry || len(r.Data) != entryData {
		return 0, nil, errors.New("not an entry")
	}
	return int64(binary.BigEndian.Uint64(r.Data)), r.Data[8:], nil
}

// Order reads the order at record i. A payment is rebuilt from its proof and
// the debit entry behind it.
func (b *Batch) Order(i int, instance ID) (s SignedOrder, err error) {
	switch r := &b.Records[i]; r.Type {
	case RecOrder:
		return DecodeSignedOrder(r.Data)
	case RecPay:
		if i+1 >= len(b.Records) {
			return s, errors.New("a payment without entries")
		}
		_, raw, err := b.Records[i+1].Entry()
		if err != nil {
			return s, err
		}
		e, _, err := DecodeEntry(raw)
		if err != nil {
			return s, err
		}
		return FromProof(r.Data, instance, &e)
	}
	return s, errors.New("not an order")
}

// Damage is an error in confirmed history. It never repairs itself.
type Damage struct {
	Offset int64
	Text   string
}

func (d *Damage) Error() string { return fmt.Sprintf("log damaged at byte %d: %s", d.Offset, d.Text) }

// errTail means the file ends with something that is not a whole, good batch.
var errTail = errors.New("incomplete tail")

type reader struct {
	r   *bufio.Reader
	at  Cursor
	buf []byte
}

func (r *reader) next() (*Batch, error) {
	var h [headerSize]byte
	n, err := io.ReadFull(r.r, h[:])
	if n == 0 && err == io.EOF {
		return nil, io.EOF
	}
	if err != nil {
		if err == io.ErrUnexpectedEOF {
			return nil, errTail
		}
		return nil, err
	}
	be := binary.BigEndian
	size := int(be.Uint32(h[24:]))
	if !bytes.Equal(h[:4], magic) || size > MaxBody {
		return nil, errTail
	}
	if cap(r.buf) < headerSize+size+hashSize {
		r.buf = make([]byte, headerSize+size+hashSize)
	}
	b := r.buf[:headerSize+size+hashSize]
	copy(b, h[:])
	if _, err := io.ReadFull(r.r, b[headerSize:]); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil, errTail
		}
		return nil, err
	}
	sum := Hash(sha256.Sum256(b[:headerSize+size]))
	if sum != Hash(b[headerSize+size:]) {
		return nil, errTail
	}
	// From here on the batch is whole, so anything wrong is real damage.
	bad := func(s string) (*Batch, error) { return nil, &Damage{r.at.Offset, s} }
	x := &Batch{Seq: be.Uint64(h[8:]), UTCms: int64(be.Uint64(h[16:])), Shard: be.Uint32(h[28:]),
		Previous: Hash(h[32:64]), Hash: sum, Offset: r.at.Offset}
	if x.Seq != r.at.Seq+1 {
		return bad("a batch is missing or out of order")
	}
	if x.Previous != r.at.Hash {
		return bad("a batch does not follow from the one before it")
	}
	if x.UTCms < r.at.UTCms {
		return bad("time goes backwards")
	}
	body := b[headerSize : headerSize+size]
	for p := 0; p < size; {
		if size-p < recHeader {
			return bad("broken record")
		}
		l := int(be.Uint32(body[p+1:]))
		if l > size-p-recHeader {
			return bad("broken record")
		}
		x.Records = append(x.Records, Record{body[p], body[p+recHeader : p+recHeader+l], r.at.Offset + headerSize + int64(p)})
		p += recHeader + l
	}
	if len(x.Records) != int(be.Uint32(h[4:])) {
		return bad("wrong record count")
	}
	r.at = Cursor{r.at.Offset + int64(len(b)), x.Seq, x.UTCms, sum}
	x.End = r.at
	return x, nil
}

// --- Files ---

type segment struct {
	path        string
	start, size int64
}

const suffix = ".ledger"

func segmentPath(dir string, start int64) string {
	return filepath.Join(dir, fmt.Sprintf("%018d%s", start, suffix))
}

// segments lists the files and checks that none is missing between them.
func segments(dir string) ([]segment, error) {
	names, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []segment
	for _, n := range names {
		name, ok := strings.CutSuffix(n.Name(), suffix)
		if !ok {
			continue
		}
		start, err := strconv.ParseInt(name, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("strange file name %s", n.Name())
		}
		st, err := n.Info()
		if err != nil {
			return nil, err
		}
		out = append(out, segment{filepath.Join(dir, n.Name()), start, st.Size()})
	}
	slices.SortFunc(out, func(a, b segment) int { return int(min(1, max(-1, a.start-b.start))) })
	for i, s := range out {
		if i == 0 && s.start != 0 {
			return nil, &Damage{0, "the first ledger file is missing"}
		}
		if i > 0 && s.start != out[i-1].start+out[i-1].size {
			return nil, &Damage{out[i-1].start, "a ledger file is missing or has a different length"}
		}
	}
	return out, nil
}

// Read calls fn for every batch from a cursor on (the zero Cursor is the start).
// It works on a copy, or while a server writes. tail is the number of bytes
// after the last good batch. The batch is valid only during fn.
func Read(dir string, from Cursor, fn func(*Batch) error) (tail int64, err error) {
	segs, err := segments(dir)
	if err != nil {
		return 0, err
	}
	if len(segs) == 0 {
		return 0, errors.New("no ledger files in " + dir)
	}
	_, tail, err = read(segs, from, fn)
	return tail, err
}

func read(segs []segment, from Cursor, fn func(*Batch) error) (Cursor, int64, error) {
	at := from
	for i, s := range segs {
		last := i == len(segs)-1
		if s.start+s.size <= at.Offset && !last {
			continue
		}
		tail, err := readFile(s, last, &at, fn)
		if err != nil || last {
			return at, tail, err
		}
	}
	return at, 0, nil
}

func readFile(s segment, last bool, at *Cursor, fn func(*Batch) error) (int64, error) {
	f, err := os.Open(s.path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if at.Offset > s.start+s.size {
		return 0, &Damage{at.Offset, "the ledger is shorter than before: confirmed history is missing"}
	}
	if _, err := f.Seek(at.Offset-s.start, io.SeekStart); err != nil {
		return 0, err
	}
	r := &reader{r: bufio.NewReaderSize(f, 1<<20), at: *at}
	for {
		b, err := r.next()
		if err == io.EOF {
			return 0, nil
		}
		if err == errTail {
			if !last {
				return 0, &Damage{r.at.Offset, "a sealed file is damaged"}
			}
			if err := laterBatch(f, s.start, r.at); err != nil {
				return 0, err
			}
			st, err := f.Stat()
			if err != nil {
				return 0, err
			}
			return s.start + st.Size() - r.at.Offset, nil
		}
		if err != nil {
			return 0, err
		}
		if err := fn(b); err != nil {
			return 0, err
		}
		*at = r.at
	}
}

// laterBatch tells a torn last write from damage in the middle: if a good batch
// with a higher number follows the bad place, confirmed history was damaged.
func laterBatch(f *os.File, start int64, at Cursor) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	const window = 4 << 20
	buf := make([]byte, window+headerSize)
	for p := at.Offset - start + 1; p < st.Size(); p += window {
		n, err := f.ReadAt(buf, p)
		if err != nil && err != io.EOF {
			return err
		}
		chunk := buf[:n]
		for i := 0; ; {
			k := bytes.Index(chunk[i:], magic)
			if k < 0 || i+k >= window {
				break
			}
			i += k
			if goodBatch(f, p+int64(i), st.Size(), at.Seq) {
				return &Damage{at.Offset, "a batch is damaged but later batches are intact"}
			}
			i++
		}
	}
	return nil
}

func goodBatch(f *os.File, off, end int64, seq uint64) bool {
	var h [headerSize]byte
	if _, err := f.ReadAt(h[:], off); err != nil {
		return false
	}
	size := int64(binary.BigEndian.Uint32(h[24:]))
	if size > MaxBody || off+headerSize+size+hashSize > end || binary.BigEndian.Uint64(h[8:]) <= seq {
		return false
	}
	b := make([]byte, headerSize+size+hashSize)
	if _, err := f.ReadAt(b, off); err != nil {
		return false
	}
	return Hash(sha256.Sum256(b[:headerSize+size])) == Hash(b[headerSize+size:])
}

// --- Writing ---

// File is what the log writes to. Tests replace it to make the disk fail.
type File interface {
	Write([]byte) (int, error)
	Sync() error
	Close() error
	ReadAt([]byte, int64) (int, error)
}

// Log is an open log that can be added to. One goroutine writes; any goroutine
// may read entries that are already on disk.
type Log struct {
	Limit int64           // size at which a file is sealed
	Wrap  func(File) File // for tests

	dir    string
	f      File
	at     Cursor
	shard  uint32
	buf    []byte
	count  uint32
	broken bool

	mu   sync.RWMutex
	segs []segment // the last one is being written; its size is the confirmed part
}

// Open reads the log through fn, beginning at a cursor, and makes it ready for
// more. A torn last write was never confirmed to anyone; it is moved to a side
// file, not deleted.
func Open(dir string, shard uint32, from Cursor, fn func(*Batch) error) (l *Log, torn string, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", err
	}
	segs, err := segments(dir)
	if err != nil {
		return nil, "", err
	}
	if len(segs) == 0 {
		if from != (Cursor{}) {
			return nil, "", &Damage{0, "the ledger files are missing"}
		}
		segs = []segment{{path: segmentPath(dir, 0)}}
		f, err := os.OpenFile(segs[0].path, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, "", err
		}
		f.Close()
	}
	at, tail, err := read(segs, from, fn)
	if err != nil {
		return nil, "", err
	}
	last := &segs[len(segs)-1]
	f, err := os.OpenFile(last.path, os.O_RDWR, 0o600)
	if err != nil {
		return nil, "", err
	}
	defer func() {
		if err != nil {
			f.Close()
		}
	}()
	end := at.Offset - last.start
	if tail > 0 {
		torn = fmt.Sprintf("%s.torn-%d", last.path, at.Offset)
		if err := saveTail(f, end, tail, torn); err != nil {
			return nil, "", err
		}
		if err := f.Truncate(end); err != nil {
			return nil, "", err
		}
		if err := f.Sync(); err != nil {
			return nil, "", err
		}
	}
	if _, err := f.Seek(end, io.SeekStart); err != nil {
		return nil, "", err
	}
	last.size = end
	l = &Log{Limit: SegmentSize, dir: dir, f: f, at: at, shard: shard, segs: segs}
	l.reset()
	return l, torn, SyncDir(dir)
}

// NewReader opens the files only for reading single entries.
func NewReader(dir string) (*Log, error) {
	segs, err := segments(dir)
	if err != nil {
		return nil, err
	}
	if len(segs) == 0 {
		return nil, &Damage{0, "the ledger files are missing"}
	}
	last := segs[len(segs)-1]
	f, err := os.Open(last.path)
	if err != nil {
		return nil, err
	}
	return &Log{dir: dir, f: f, segs: segs, broken: true, at: Cursor{Offset: last.start + last.size}}, nil
}

// SyncDir makes new file names safe against power loss, where the system can.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	_ = d.Sync() // Windows cannot do this
	return nil
}

func saveTail(f *os.File, off, n int64, to string) error {
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, io.NewSectionReader(f, off, n)); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func (l *Log) reset() {
	if cap(l.buf) < headerSize {
		l.buf = make([]byte, headerSize, 1<<20)
	}
	l.buf, l.count = l.buf[:headerSize], 0
}

func (l *Log) header(typ byte, n int) (loc int64) {
	loc = l.at.Offset + int64(len(l.buf))
	l.buf = append(l.buf, typ)
	l.buf = binary.BigEndian.AppendUint32(l.buf, uint32(n))
	l.count++
	return loc
}

// Add puts a record into the batch being built and gives its place.
func (l *Log) Add(typ byte, data []byte) int64 {
	loc := l.header(typ, len(data))
	l.buf = append(l.buf, data...)
	return loc
}

// AddOrder adds a signed order; a payment is kept as a short proof.
func (l *Log) AddOrder(s *SignedOrder) {
	if s.Op == OpPay {
		p := s.Proof()
		l.Add(RecPay, p[:])
		return
	}
	l.header(RecOrder, SignedOrderSize)
	l.buf = s.AppendTo(l.buf)
}

// AddEntry adds a ledger entry with the place of the account's entry before it.
func (l *Log) AddEntry(e *[EntrySize]byte, previous int64) int64 {
	loc := l.header(RecEntry, entryData)
	l.buf = binary.BigEndian.AppendUint64(l.buf, uint64(previous))
	l.buf = append(l.buf, e[:]...)
	return loc
}

// Pending is the size of the batch being built.
func (l *Log) Pending() int { return len(l.buf) - headerSize }

// Commit seals the batch, writes it and waits until the disk has it. After any
// error the log refuses more writes: the state of the disk is then unknown.
// send, if given, gets its own copy of the bytes before they are written, so that
// other servers can save them at the same time.
func (l *Log) Commit(now int64, send func(from Cursor, data []byte, to Cursor)) error {
	if l.broken {
		return errBroken
	}
	if l.count == 0 {
		return nil
	}
	if now < l.at.UTCms {
		return errors.New("time goes backwards")
	}
	be := binary.BigEndian
	h := l.buf
	copy(h, magic)
	be.PutUint32(h[4:], l.count)
	be.PutUint64(h[8:], l.at.Seq+1)
	be.PutUint64(h[16:], uint64(now))
	be.PutUint32(h[24:], uint32(l.Pending()))
	be.PutUint32(h[28:], l.shard)
	copy(h[32:], l.at.Hash[:])
	sum := Hash(sha256.Sum256(l.buf))
	l.buf = append(l.buf, sum[:]...)
	to := Cursor{l.at.Offset + int64(len(l.buf)), l.at.Seq + 1, now, sum}
	if send != nil {
		send(l.at, bytes.Clone(l.buf), to)
	}
	return l.save(to, true)
}

var errBroken = errors.New("the log stopped after a disk error")

// save writes the finished batch in buf.
func (l *Log) save(to Cursor, sync bool) error {
	if _, err := l.f.Write(l.buf); err != nil {
		l.broken = true
		return err
	}
	if sync {
		if err := l.f.Sync(); err != nil {
			l.broken = true
			return err
		}
	}
	l.mu.Lock()
	l.at = to
	last := &l.segs[len(l.segs)-1]
	last.size = l.at.Offset - last.start
	full := last.size >= l.Limit
	l.mu.Unlock()
	l.reset()
	if !full {
		return nil
	}
	if !sync {
		if err := l.f.Sync(); err != nil {
			l.broken = true
			return err
		}
	}
	if err := l.rotate(); err != nil {
		l.broken = true
		return err
	}
	return nil
}

// Append saves whole batches that another server sent. fn checks each batch
// before it is written; if it refuses one, the log takes no more.
func (l *Log) Append(data []byte, fn func(*Batch) error) error {
	if l.broken {
		return errBroken
	}
	r := &reader{r: bufio.NewReaderSize(bytes.NewReader(data), 1<<16), at: l.at}
	for {
		b, err := r.next()
		if err == io.EOF {
			break
		}
		if err == nil {
			// fn may look up entries of this batch, so it must be in buf already.
			l.buf = append(l.buf[:0], r.buf[:b.End.Offset-b.Offset]...)
			err = fn(b)
		}
		if err == nil {
			err = l.save(b.End, false)
		}
		if err != nil {
			l.broken = true
			return err
		}
	}
	if err := l.f.Sync(); err != nil {
		l.broken = true
		return err
	}
	return nil
}

// Next reads the header and the hash of the first batch in data.
func Next(from Cursor, data []byte) (to Cursor, err error) {
	be := binary.BigEndian
	if len(data) < headerSize+hashSize || !bytes.Equal(data[:4], magic) {
		return to, errors.New("not a batch")
	}
	size := int(be.Uint32(data[24:]))
	if size > MaxBody || len(data) < headerSize+size+hashSize {
		return to, errors.New("not a whole batch")
	}
	n := headerSize + size + hashSize
	return Cursor{from.Offset + int64(n), be.Uint64(data[8:]), int64(be.Uint64(data[16:])), Hash(data[n-hashSize : n])}, nil
}

// Batches reads whole batches from a cursor on: at least one, and no more than
// about max bytes. Any goroutine may call it.
func (l *Log) Batches(from Cursor, max int) (data []byte, to Cursor, err error) {
	to = from
	for len(data) == 0 || len(data) < max {
		var h [headerSize]byte
		if err := l.readAt(h[:], to.Offset); err != nil {
			if len(data) > 0 {
				return data, to, nil // the end of the log
			}
			return nil, from, err
		}
		size := int(binary.BigEndian.Uint32(h[24:]))
		if !bytes.Equal(h[:4], magic) || size > MaxBody {
			return nil, from, &Damage{to.Offset, "no batch at this place"}
		}
		if len(data) > 0 && len(data)+size > max {
			break
		}
		at := len(data)
		data = append(data, make([]byte, headerSize+size+hashSize)...)
		if err := l.readAt(data[at:], to.Offset); err != nil {
			return nil, from, err
		}
		next, err := Next(to, data[at:])
		if err != nil {
			return nil, from, err
		}
		to = next
	}
	return data, to, nil
}

// Has reports whether this log contains exactly the history up to a cursor.
// Because the hashes are chained, one comparison is enough. Any goroutine may
// call it.
func (l *Log) Has(c Cursor) bool {
	l.mu.RLock()
	head := l.at
	l.mu.RUnlock()
	if c.Offset >= head.Offset {
		return c == head
	}
	var h [headerSize]byte
	if c.Offset < 0 || l.readAt(h[:], c.Offset) != nil {
		return false
	}
	return bytes.Equal(h[:4], magic) && binary.BigEndian.Uint64(h[8:]) == c.Seq+1 && Hash(h[32:64]) == c.Hash
}

// Cut closes the log and removes everything after a cursor. It is only for
// batches that were never confirmed; they are kept in side files.
func (l *Log) Cut(at Cursor) error {
	l.broken = true
	if err := l.f.Close(); err != nil {
		return err
	}
	for i := len(l.segs) - 1; i >= 0; i-- {
		s := l.segs[i]
		if s.start+s.size <= at.Offset {
			break
		}
		if err := os.Chmod(s.path, 0o600); err != nil {
			return err
		}
		f, err := os.OpenFile(s.path, os.O_RDWR, 0o600)
		if err != nil {
			return err
		}
		keep := max(0, at.Offset-s.start)
		err = saveTail(f, keep, s.size-keep, fmt.Sprintf("%s.cut-%d", s.path, l.at.Seq))
		if err == nil {
			if err = f.Truncate(keep); err == nil {
				err = f.Sync()
			}
		}
		f.Close()
		if err != nil {
			return err
		}
		// A file that begins exactly here stays, empty: the one before it is sealed.
		if s.start > at.Offset {
			if err := os.Remove(s.path); err != nil {
				return err
			}
		}
	}
	return SyncDir(l.dir)
}

// rotate seals the current file and starts the next one.
func (l *Log) rotate() error {
	next := segment{path: segmentPath(l.dir, l.at.Offset), start: l.at.Offset}
	f, err := os.OpenFile(next.path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	if err := SyncDir(l.dir); err != nil {
		f.Close()
		return err
	}
	var w File = f
	if l.Wrap != nil {
		w = l.Wrap(f)
	}
	path := l.segs[len(l.segs)-1].path
	l.mu.Lock()
	old := l.f
	l.f = w
	l.segs = append(l.segs, next)
	l.mu.Unlock()
	// Nobody reads through the old file any more; readers open it by its name.
	if err := old.Close(); err != nil {
		return err
	}
	return os.Chmod(path, 0o400)
}

// Use applies Wrap to the open file. Tests call it once after Open.
func (l *Log) Use(wrap func(File) File) { l.Wrap, l.f = wrap, wrap(l.f) }

func (l *Log) Close() error { return l.f.Close() }

// Head is the place after the last confirmed batch.
func (l *Log) Head() Cursor { return l.at }

// Broken reports whether a disk error stopped the log.
func (l *Log) Broken() bool { return l.broken }

// Files is the number of ledger files.
func (l *Log) Files() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.segs)
}

// readAt reads confirmed bytes from whichever file holds them.
func (l *Log) readAt(b []byte, loc int64) error {
	l.mu.RLock()
	i, exact := slices.BinarySearchFunc(l.segs, loc, func(s segment, loc int64) int {
		return int(min(1, max(-1, s.start-loc)))
	})
	if !exact {
		i--
	}
	if i < 0 || loc-l.segs[i].start+int64(len(b)) > l.segs[i].size {
		l.mu.RUnlock()
		return errors.New("no record at this place")
	}
	s := l.segs[i]
	if i == len(l.segs)-1 {
		defer l.mu.RUnlock() // rotation must not close the file now
		_, err := l.f.ReadAt(b, loc-s.start)
		return err
	}
	l.mu.RUnlock()
	f, err := os.Open(s.path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.ReadAt(b, loc-s.start)
	return err
}

// Entry reads one entry, its hash and the place of the account's entry before it.
func (l *Log) Entry(loc int64) (e Entry, h Hash, previous int64, err error) {
	b := make([]byte, recHeader+entryData)
	if err = l.readAt(b, loc); err != nil {
		return
	}
	return parseEntry(b)
}

func parseEntry(b []byte) (e Entry, h Hash, previous int64, err error) {
	if b[0] != RecEntry || binary.BigEndian.Uint32(b[1:]) != entryData {
		err = errors.New("no entry at this place")
		return
	}
	e, h, err = DecodeEntry(b[recHeader+8:])
	return e, h, int64(binary.BigEndian.Uint64(b[recHeader:])), err
}

// OwnEntry is Entry for the writing goroutine: it also finds entries of the
// batch that is still being built.
func (l *Log) OwnEntry(loc int64) (Entry, bool) {
	if p := loc - l.at.Offset; p >= headerSize {
		if p+recHeader+entryData > int64(len(l.buf)) {
			return Entry{}, false
		}
		e, _, _, err := parseEntry(l.buf[p : p+recHeader+entryData])
		return e, err == nil
	}
	e, _, _, err := l.Entry(loc)
	return e, err == nil
}

// Ended reads the end of a hold.
func (l *Log) Ended(loc int64) (Ended, error) {
	b := make([]byte, recHeader+EndedSize)
	if err := l.readAt(b, loc); err != nil {
		return Ended{}, err
	}
	if b[0] != RecEnded {
		return Ended{}, errors.New("no end of a hold at this place")
	}
	return DecodeEnded(b[recHeader:])
}
