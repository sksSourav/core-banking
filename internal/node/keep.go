package node

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	. "corebank/internal/format"
	"corebank/internal/index"
	"corebank/internal/ledger"
	"corebank/internal/logs"
	"corebank/internal/store"
)

// This file keeps memory small and starts quick: old transaction numbers move
// to the index on disk, and a snapshot saves the accounts now and then. Both can
// be deleted at any time; the ledger files are the only truth.

const (
	chunkRows   = 500_000
	chunkMs     = 5 * 60_000
	forgetAtOne = 10_000 // numbers dropped from memory between two batches
	snapshots   = 2      // how many to keep
)

// chunk is a part of the ledger whose numbers go into one index file.
type chunk struct {
	rows  []index.Row
	start int64 // time of its first number
	to    store.Cursor
	full  bool
}

// old lets the core find what it no longer remembers.
type old struct{ n *Node }

func (o old) Find(id ID) (int64, bool) {
	r, ok, err := o.n.index.Find(id)
	if err != nil {
		o.n.opt.Log.Write(logs.Critical, "D2013", id.String(), nil)
	}
	return r.Loc, ok && err == nil
}

func (o old) Entry(loc int64) (Entry, bool) {
	if o.n.log != nil {
		return o.n.log.OwnEntry(loc)
	}
	return o.n.reader.OwnEntry(loc)
}

// finished notes a number that will not change any more. With keep false the
// index has it already, so the core can forget it at once.
func (n *Node) finished(id ID, keep bool) {
	t, ok := n.core.Tx(id)
	if !ok || t.State == Held {
		return
	}
	if !keep {
		n.core.Forget(id)
		return
	}
	n.remember(index.Row{ID: id, Digest: t.Digest, Loc: t.Loc})
}

func (n *Node) remember(r index.Row) {
	if len(n.chunks) == 0 || n.chunks[len(n.chunks)-1].full {
		n.chunks = append(n.chunks, &chunk{})
	}
	c := n.chunks[len(n.chunks)-1]
	c.rows = append(c.rows, r)
}

// batchEnd closes the chunk when it is large or old enough.
func (n *Node) batchEnd(at store.Cursor) {
	if len(n.chunks) == 0 {
		return
	}
	c := n.chunks[len(n.chunks)-1]
	if c.full {
		return
	}
	if c.start == 0 {
		c.start = at.UTCms
	}
	c.to = at
	c.full = len(c.rows) >= chunkRows || at.UTCms-c.start >= chunkMs
}

// recall reads the numbers of a batch from before the snapshot.
func (n *Node) recall(b *store.Batch) error {
	add := func(id ID, t ledger.Tx) {
		n.core.Remember(id, t)
		n.remember(index.Row{ID: id, Digest: t.Digest, Loc: t.Loc})
	}
	for i := range b.Records {
		r := &b.Records[i]
		switch r.Type {
		case store.RecPay, store.RecOrder:
			s, err := b.Order(i, n.G.Instance)
			if err != nil {
				return &store.Damage{Offset: b.Offset, Text: err.Error()}
			}
			if s.Op == OpPay || s.Op == OpOpen || s.Op == OpIssue || s.Op == OpMark {
				if i+1 >= len(b.Records) {
					return &store.Damage{Offset: b.Offset, Text: "an entry is missing"}
				}
				add(s.Txn, ledger.Tx{Digest: s.Digest().Short(), State: Done, Loc: b.Records[i+1].Loc})
			}
		case store.RecEnded:
			e, err := DecodeEnded(r.Data)
			if err != nil || e.State == Done && i+1 >= len(b.Records) {
				return &store.Damage{Offset: b.Offset, Text: "broken end of a hold"}
			}
			loc := r.Loc
			if e.State == Done {
				loc = b.Records[i+1].Loc
			}
			add(e.Txn, ledger.Tx{Digest: e.Digest, State: e.State, Loc: loc})
		}
	}
	n.now = b.UTCms
	n.batchEnd(b.End)
	return nil
}

// ready gives the oldest chunk once no number in it can come back as new.
func (n *Node) ready() *chunk {
	if len(n.chunks) == 0 || !n.chunks[0].full || n.chunks[0].to.Seq > n.known.Seq || n.chunks[0].to.UTCms >= n.now-RememberMs {
		return nil
	}
	return n.chunks[0]
}

// indexNow is used while starting: it writes index files without waiting for
// anything else.
func (n *Node) indexNow() error {
	for c := n.ready(); c != nil; c = n.ready() {
		if err := n.index.Add(c.rows, c.to); err != nil {
			return err
		}
		for _, r := range c.rows {
			n.core.Forget(r.ID)
		}
		n.chunks = n.chunks[1:]
	}
	return nil
}

// keepIndex does the same while payments run: the disk work is in the
// background, and forgetting is spread over many batches.
func (n *Node) keepIndex() {
	select {
	case c := <-n.indexed:
		n.forget = append(n.forget, c.rows...)
	default:
	}
	k := min(forgetAtOne, len(n.forget))
	for _, r := range n.forget[:k] {
		n.core.Forget(r.ID)
	}
	if n.forget = n.forget[k:]; len(n.forget) == 0 {
		n.forget = nil
	}
	c := n.ready()
	if c == nil || n.indexBad.Load() {
		return
	}
	select {
	case <-n.indexing:
	default:
		return
	}
	n.chunks = n.chunks[1:]
	go func() {
		defer func() { n.indexing <- struct{}{} }()
		if err := n.index.Add(c.rows, c.to); err != nil {
			// The numbers stay in memory, so nothing can happen twice. The index
			// must not have a hole, so it waits for the next start.
			n.indexBad.Store(true)
			n.opt.Log.Write(logs.Critical, "D2015", "", nil)
			return
		}
		n.indexed <- c
	}()
}

// --- Snapshots ---

var snapMagic = []byte("CBS2")

// snapshot copies the state between two batches and writes it in the background.
func (n *Node) snapshot(wait bool) {
	at := n.log.Head()
	if at == n.snapped || len(n.unsealed) > 0 {
		return // every checkpoint up to a snapshot must be on disk before it
	}
	n.lastSnap = time.Now()
	if wait {
		<-n.snapping
	} else {
		select {
		case <-n.snapping:
		default:
			return
		}
	}
	state := n.core.Copy()
	marks := [4]uint64{n.lastTerm, n.lastFrom, n.seals, n.sealedAt}
	n.snapped = at
	work := func() {
		defer func() { n.snapping <- struct{}{} }()
		n.sealing <- <-n.sealing // wait for the last checkpoint
		if n.cpFailed.Load() {
			return
		}
		if err := n.writeSnapshot(at, marks, state); err != nil {
			n.opt.Log.Write(logs.Error, "D2015", "", nil)
			return
		}
		n.opt.Log.Write(logs.Info, "D2016", "", map[string]any{"batch": at.Seq})
	}
	if wait {
		work()
	} else {
		go work()
	}
}

func (n *Node) writeSnapshot(at store.Cursor, marks [4]uint64, state *ledger.Copy) error {
	dir := snapshotDir(n.dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	g, err := json.Marshal(n.G)
	if err != nil {
		return err
	}
	b := append([]byte{}, snapMagic...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(g)))
	b = append(b, g...)
	b = binary.BigEndian.AppendUint64(b, uint64(at.Offset))
	b = binary.BigEndian.AppendUint64(b, at.Seq)
	b = binary.BigEndian.AppendUint64(b, uint64(at.UTCms))
	b = append(b, at.Hash[:]...)
	for _, m := range marks {
		b = binary.BigEndian.AppendUint64(b, m)
	}
	b = append(b, state.Encode()...)
	sum := sha256.Sum256(b)
	b = append(b, ed25519.Sign(n.key, sum[:])...)
	path := filepath.Join(dir, fmt.Sprintf("%018d.snapshot", at.Offset))
	f, err := os.OpenFile(path+".new", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(b); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(path+".new", path); err != nil {
		return err
	}
	if err := store.SyncDir(dir); err != nil {
		return err
	}
	all := snapshotFiles(n.dir)
	for _, p := range all[min(snapshots, len(all)):] {
		os.Remove(p)
	}
	return nil
}

// snapshotFiles lists the snapshots, newest first.
func snapshotFiles(dir string) []string {
	all, _ := filepath.Glob(filepath.Join(snapshotDir(dir), "*.snapshot"))
	slices.Sort(all)
	slices.Reverse(all)
	return all
}

// loadSnapshot takes the newest snapshot that is whole and signed. Without one,
// the start reads the ledger from its first byte.
func (n *Node) loadSnapshot() {
	for _, path := range snapshotFiles(n.dir) {
		if err := n.readSnapshot(path); err != nil {
			n.opt.Log.Write(logs.Warning, "D2014", "", nil)
			continue
		}
		n.StartedAt.FromSnapshot = true
		return
	}
}

func (n *Node) readSnapshot(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	bad := errors.New("not a whole snapshot")
	if len(b) < 8+88+64 || string(b[:4]) != string(snapMagic) {
		return bad
	}
	body, sig := b[:len(b)-64], b[len(b)-64:]
	sum := sha256.Sum256(body)
	key := Public(n.key)
	if !ed25519.Verify(key[:], sum[:], sig) {
		return bad
	}
	size := int(binary.BigEndian.Uint32(b[4:]))
	if len(body) < 8+size+88 {
		return bad
	}
	var g Genesis
	if err := json.Unmarshal(body[8:8+size], &g); err != nil {
		return err
	}
	c := body[8+size:]
	at := store.Cursor{Offset: int64(binary.BigEndian.Uint64(c)), Seq: binary.BigEndian.Uint64(c[8:]),
		UTCms: int64(binary.BigEndian.Uint64(c[16:])), Hash: Hash(c[24:56])}
	var marks [4]uint64
	for i := range marks {
		marks[i] = binary.BigEndian.Uint64(c[56+8*i:])
	}
	if last := n.sealed.Load(); marks[2] > 0 && (last == nil || last.Number < marks[2]) {
		return errors.New("checkpoints before the snapshot are missing")
	}
	core, err := ledger.Restore(g, old{n}, c[88:])
	if err != nil {
		return err
	}
	n.lastTerm, n.lastFrom, n.seals, n.sealedAt = marks[0], marks[1], marks[2], marks[3]
	core.Each(func(a *ledger.Account) {
		if a.Key != (Hash{}) {
			n.keys[a.No] = a.Key
		}
	})
	n.G, n.core, n.snapped, n.now = g, core, at, at.UTCms
	return nil
}
