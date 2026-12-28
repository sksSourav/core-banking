// Package store keeps one shard's log: a single file that only grows.
//
// The file is a row of batches. Each batch is
//
//	header 64 bytes: "CBL1", record count, sequence, UTC ms, body length, shard, previous batch hash
//	body: records, each with a type byte and a 4-byte length
//	hash 32 bytes: SHA-256 of header and body
//
// A batch is confirmed only after it was synced to disk.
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

	. "corebank/internal/format"
)

const (
	headerSize = 64
	hashSize   = 32
	recHeader  = 5
	MaxBody    = 32 << 20

	RecGenesis = 1 // JSON
	RecOrder   = 2 // signed order
	RecEntry   = 3 // 256-byte ledger entry
	RecExpired = 4 // transaction number of a hold that ran out of time
)

var magic = []byte("CBL1")

// Batch is one decoded batch. Records point into its body.
type Batch struct {
	Seq      uint64
	UTCms    int64
	Shard    uint32
	Previous Hash
	Hash     Hash
	Offset   int64 // where the batch starts in the file
	Records  []Record
}

// Record is one item of a batch. Offset is the file position of its data.
type Record struct {
	Type   byte
	Data   []byte
	Offset int64
}

// Damage is an error in the middle of the log. It never repairs itself.
type Damage struct {
	Offset int64
	Text   string
}

func (d *Damage) Error() string { return fmt.Sprintf("log damaged at byte %d: %s", d.Offset, d.Text) }

// errTail means the file ends with something that is not a whole, good batch.
var errTail = errors.New("incomplete tail")

type reader struct {
	r    *bufio.Reader
	off  int64
	seq  uint64
	time int64
	prev Hash
	buf  []byte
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
	bad := func(s string) (*Batch, error) { return nil, &Damage{r.off, s} }
	x := &Batch{Seq: be.Uint64(h[8:]), UTCms: int64(be.Uint64(h[16:])), Shard: be.Uint32(h[28:]),
		Previous: Hash(h[32:64]), Hash: sum, Offset: r.off}
	if x.Seq != r.seq+1 {
		return bad("a batch is missing or out of order")
	}
	if x.Previous != r.prev {
		return bad("a batch does not follow from the one before it")
	}
	if x.UTCms < r.time {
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
		x.Records = append(x.Records, Record{body[p], body[p+recHeader : p+recHeader+l],
			r.off + headerSize + int64(p) + recHeader})
		p += recHeader + l
	}
	if len(x.Records) != int(be.Uint32(h[4:])) {
		return bad("wrong record count")
	}
	r.off += int64(len(b))
	r.seq, r.prev, r.time = x.Seq, sum, x.UTCms
	return x, nil
}

// Read calls fn for every batch of a log or a copy of it. tail is the number of
// bytes after the last good batch: normal while a server writes, and otherwise
// the trace of a crash or of damage. The batch is valid only during fn.
func Read(path string, fn func(*Batch) error) (tail int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	_, tail, err = read(f, fn)
	return tail, err
}

func read(f *os.File, fn func(*Batch) error) (*reader, int64, error) {
	r := &reader{r: bufio.NewReaderSize(f, 1<<20)}
	for {
		b, err := r.next()
		if err == io.EOF {
			return r, 0, nil
		}
		if err == errTail {
			if err := laterBatch(f, r.off, r.seq); err != nil {
				return r, 0, err
			}
			st, err := f.Stat()
			if err != nil {
				return r, 0, err
			}
			return r, st.Size() - r.off, nil
		}
		if err != nil {
			return r, 0, err
		}
		if err := fn(b); err != nil {
			return r, 0, err
		}
	}
}

// laterBatch tells a torn last write from damage in the middle: if a good batch
// with a higher number follows the bad place, confirmed history was damaged.
func laterBatch(f *os.File, off int64, seq uint64) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	const window = 4 << 20
	buf := make([]byte, window+headerSize)
	for p := off + 1; p < st.Size(); p += window {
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
			if goodBatch(f, p+int64(i), st.Size(), seq) {
				return &Damage{off, "a batch is damaged but later batches are intact"}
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

// File is what the log writes to. Tests replace it to make the disk fail.
type File interface {
	Write([]byte) (int, error)
	Sync() error
	Close() error
	ReadAt([]byte, int64) (int, error)
}

// Log is an open log that can be added to.
type Log struct {
	F      File
	off    int64
	seq    uint64
	time   int64
	prev   Hash
	shard  uint32
	buf    []byte
	count  uint32
	broken bool
}

// Open reads the whole log through fn and makes it ready for more. A torn last
// write was never confirmed to anyone; it is moved to a side file, not deleted.
func Open(path string, shard uint32, fn func(*Batch) error) (l *Log, torn string, err error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, "", err
	}
	defer func() {
		if err != nil {
			f.Close()
		}
	}()
	r, tail, err := read(f, fn)
	if err != nil {
		return nil, "", err
	}
	if tail > 0 {
		torn = fmt.Sprintf("%s.torn-%d", path, r.off)
		if err := saveTail(f, r.off, tail, torn); err != nil {
			return nil, "", err
		}
		if err := f.Truncate(r.off); err != nil {
			return nil, "", err
		}
		if err := f.Sync(); err != nil {
			return nil, "", err
		}
	}
	if _, err := f.Seek(r.off, io.SeekStart); err != nil {
		return nil, "", err
	}
	l = &Log{F: f, off: r.off, seq: r.seq, time: r.time, prev: r.prev, shard: shard}
	l.reset()
	return l, torn, nil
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

// Add puts a record into the batch being built and gives its future position.
func (l *Log) Add(typ byte, data []byte) int64 {
	l.header(typ, len(data))
	l.buf = append(l.buf, data...)
	return l.off + int64(len(l.buf)-len(data))
}

// AddOrder is Add for a signed order, without a copy in between.
func (l *Log) AddOrder(s *SignedOrder) {
	l.header(RecOrder, SignedOrderSize)
	l.buf = s.AppendTo(l.buf)
}

func (l *Log) header(typ byte, n int) {
	l.buf = append(l.buf, typ)
	l.buf = binary.BigEndian.AppendUint32(l.buf, uint32(n))
	l.count++
}

// Pending is the size of the batch being built.
func (l *Log) Pending() int { return len(l.buf) - headerSize }

// Commit seals the batch, writes it and waits until the disk has it. After any
// error the log refuses more writes: the state of the disk is then unknown.
func (l *Log) Commit(now int64) error {
	if l.broken {
		return errors.New("the log stopped after a disk error")
	}
	if l.count == 0 {
		return nil
	}
	if now < l.time {
		return errors.New("time goes backwards")
	}
	be := binary.BigEndian
	h := l.buf
	copy(h, magic)
	be.PutUint32(h[4:], l.count)
	be.PutUint64(h[8:], l.seq+1)
	be.PutUint64(h[16:], uint64(now))
	be.PutUint32(h[24:], uint32(l.Pending()))
	be.PutUint32(h[28:], l.shard)
	copy(h[32:], l.prev[:])
	sum := Hash(sha256.Sum256(l.buf))
	l.buf = append(l.buf, sum[:]...)
	if _, err := l.F.Write(l.buf); err != nil {
		l.broken = true
		return err
	}
	if err := l.F.Sync(); err != nil {
		l.broken = true
		return err
	}
	l.off += int64(len(l.buf))
	l.seq, l.time, l.prev = l.seq+1, now, sum
	l.reset()
	return nil
}

func (l *Log) Close() error { return l.F.Close() }

// Head gives the number, time and hash of the last batch.
func (l *Log) Head() (uint64, int64, Hash) { return l.seq, l.time, l.prev }

// Size is the length of the log in bytes.
func (l *Log) Size() int64 { return l.off }

// Entry reads one ledger entry from the file. Any goroutine may call it.
func (l *Log) Entry(off int64) (Entry, Hash, error) {
	var b [EntrySize]byte
	if _, err := l.F.ReadAt(b[:], off); err != nil {
		return Entry{}, Hash{}, err
	}
	return DecodeEntry(b[:])
}

// Broken reports whether a disk error stopped the log.
func (l *Log) Broken() bool { return l.broken }
