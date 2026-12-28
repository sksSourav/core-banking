// Package node runs one copy of a shard: one goroutine decides, in order, and one
// disk write confirms many orders at once. copies.go keeps several servers equal.
package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"corebank/internal/auth"
	. "corebank/internal/format"
	"corebank/internal/index"
	"corebank/internal/ledger"
	"corebank/internal/logs"
	"corebank/internal/store"
)

const (
	maxBatch = 8192
	Shard    = 1
)

var (
	ErrSignature = &ledger.Error{Code: "wrong_signature", Text: "the signature is missing or wrong"}
	ErrBusy      = &ledger.Error{Code: "busy", Text: "too many orders are waiting; send the same order again"}
	ErrStopped   = &ledger.Error{Code: "stopped", Text: "the server is stopping; send the same order again later"}
	ErrPlace     = &ledger.Error{Code: "bad_place", Text: "this account has no entry at that place"}
	ErrDisk      = &ledger.Error{Code: "unknown_outcome", Text: "the disk failed; send the same order again later to learn the outcome"}
)

// Options for Open. The zero value is right for normal use.
type Options struct {
	Clock           func() int64 // UTC ms
	CheckpointEvery time.Duration
	SnapshotEvery   time.Duration
	SegmentSize     int64 // size at which a ledger file is sealed
	Full            bool  // read the whole ledger again instead of starting from a snapshot
	WrapFile        func(store.File) store.File
	Group           *Group // the other copies; nil means that this is the only one
	Log             *logs.Writer
}

// Node is a running shard.
type Node struct {
	G      Genesis
	opt    Options
	dir    string
	key    ed25519.PrivateKey
	lock   *os.File
	log    *store.Log
	core   *ledger.Core
	index  *index.Index
	reader *store.Log // reads old entries while the log is not open yet
	now    int64

	chunks    []*chunk // numbers that are not in the index yet, oldest first
	forget    []index.Row
	indexing  chan struct{} // holds one token while no index file is being written
	indexed   chan *chunk
	indexBad  atomic.Bool
	snapping  chan struct{} // the same for snapshots
	snapped   store.Cursor
	lastSnap  time.Time
	StartedAt Start

	mu   sync.RWMutex
	keys map[AccountNo]Hash

	jobs     chan *job
	quit     chan struct{}
	done     chan struct{}
	stopped  sync.Once
	ticker   *time.Ticker
	deciding bool
	killed   bool
	fatal    error         // why the deciding goroutine ended
	cut      *store.Cursor // remove everything after this place

	copies
	senders sync.WaitGroup

	sealed   atomic.Pointer[Sealed]
	sealing  chan struct{} // holds one token while no checkpoint is being made
	seals    uint64        // number of the last checkpoint that the ledger asks for
	sealedAt uint64        // the batch that asks for it
	unsealed []unsealed    // checkpoints that wait until their batch is confirmed
	cpFile   *os.File
	cpFailed atomic.Bool
	lastSeal time.Time
}

// Sealed is a checkpoint with the tree behind it.
type Sealed struct {
	Checkpoint
	Tree *Tree
}

type job struct {
	order  *SignedOrder
	digest Hash
	view   func(*ledger.Core)
	reply  chan outcome
	out    outcome
}

type outcome struct {
	tx    ledger.Tx
	known bool
	held  int64 // when the hold was made
	err   error
}

// Start tells how much a start had to read.
type Start struct {
	FromSnapshot bool
	Batches      uint64 // read after the snapshot
}

// Init creates a new, empty system and its keys.
func Init(dir, currency string, fees FeeTable, yearlyLimit int64, now int64) (*Genesis, error) {
	if _, err := os.Stat(LogPath(dir)); err == nil {
		return nil, errors.New("there is already a system in " + dir)
	}
	if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
		return nil, err
	}
	g := &Genesis{Format: 1, Instance: NewID(now), Currency: currency, CreatedUTCms: now,
		YearlyIssueLimit: yearlyLimit, Fees: fees}
	pub := map[string]Hash{}
	for _, name := range KeyNames {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		if err := SaveKey(KeyPath(dir, name), k); err != nil {
			return nil, err
		}
		pub[name] = Public(k)
	}
	g.CustomerKey = pub["customers"]
	g.OperatorKey, g.CourtKey = pub["operator"], pub["court"]
	g.IssuerKeys = [2]Hash{pub["issuer1"], pub["issuer2"]}
	g.FeeServerKeys = [2]Hash{pub["fee1"], pub["fee2"]}
	g.IssuanceAccount = AccountCandidate(g.Instance, ID{1}, Hash{}, 0)
	g.FeeAccount = AccountCandidate(g.Instance, ID{2}, Hash{}, 0)
	if err := g.Check(); err != nil {
		return nil, err
	}
	return g, begin(dir, g)
}

// begin writes the first batch. It is the same on every copy.
func begin(dir string, g *Genesis) error {
	b, err := json.Marshal(g)
	if err != nil {
		return err
	}
	l, _, err := store.Open(LogPath(dir), Shard, store.Cursor{}, func(*store.Batch) error { return errors.New("not empty") })
	if err != nil {
		return err
	}
	defer l.Close()
	l.Add(store.RecGenesis, b)
	if err := l.Commit(g.CreatedUTCms, nil); err != nil {
		return err
	}
	return store.SyncDir(dir)
}

// InitCopy makes the data folder of one server of a group.
func InitCopy(dir string, g *Genesis, operator, server ed25519.PrivateKey) error {
	if _, err := os.Stat(LogPath(dir)); err == nil {
		return errors.New("there is already a system in " + dir)
	}
	if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
		return err
	}
	if err := SaveKey(KeyPath(dir, "operator"), operator); err != nil {
		return err
	}
	if err := SaveKey(KeyPath(dir, "server"), server); err != nil {
		return err
	}
	b, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(genesisPath(dir), append(b, '\n'), 0o600); err != nil {
		return err
	}
	if err := writeBallot(dir, ballot{}); err != nil {
		return err
	}
	return begin(dir, g)
}

// Rebuild moves a damaged copy aside and begins an empty one. The other servers
// then send it everything. It does not vote until it caught up.
func Rebuild(dir string, now int64) (aside string, err error) {
	raw, err := os.ReadFile(genesisPath(dir))
	if err != nil {
		return "", errors.New("only a server of a group can be rebuilt: " + err.Error())
	}
	var g Genesis
	if err := json.Unmarshal(raw, &g); err != nil {
		return "", err
	}
	lock, err := store.Lock(filepath.Join(dir, "lock"))
	if err != nil {
		return "", err
	}
	defer lock.Close()
	b, err := readBallot(dir)
	if err != nil {
		b = ballot{}
	}
	b.Joining = true
	if err := writeBallot(dir, b); err != nil {
		return "", err
	}
	aside = filepath.Join(dir, fmt.Sprintf("old-%d", now))
	if err := os.Mkdir(aside, 0o700); err != nil {
		return "", err
	}
	for _, p := range []string{indexDir(dir), snapshotDir(dir), CheckpointPath(dir), LogPath(dir)} {
		if err := os.Rename(p, filepath.Join(aside, filepath.Base(p))); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	return aside, begin(dir, &g)
}

// Open loads the newest snapshot, carries out everything after it again, checks
// it against the checkpoints and starts the shard.
func Open(dir string, opt Options) (*Node, error) {
	if opt.Clock == nil {
		opt.Clock = func() int64 { return time.Now().UnixMilli() }
	}
	if opt.CheckpointEvery == 0 {
		opt.CheckpointEvery = 10 * time.Second
	}
	if _, err := os.Stat(LogPath(dir)); err != nil {
		return nil, fmt.Errorf("no system in %s; run \"corebank init\" first", dir)
	}
	key, err := LoadKey(KeyPath(dir, "operator"))
	if err != nil {
		return nil, err
	}
	lock, err := store.Lock(filepath.Join(dir, "lock"))
	if err != nil {
		return nil, err
	}
	if opt.SnapshotEvery == 0 {
		opt.SnapshotEvery = 5 * time.Minute
	}
	if opt.SegmentSize == 0 {
		opt.SegmentSize = store.SegmentSize
	}
	if opt.Group == nil {
		opt.Group = &Group{Self: 1, Size: 1}
	} else {
		g := *opt.Group
		opt.Group = &g
	}
	if opt.Group.Quiet == 0 {
		opt.Group.Quiet = time.Second
	}
	n := &Node{opt: opt, dir: dir, key: key, lock: lock, keys: map[AccountNo]Hash{},
		jobs: make(chan *job, 2*maxBatch), quit: make(chan struct{}), done: make(chan struct{}),
		sealing: make(chan struct{}, 1), snapping: make(chan struct{}, 1), indexing: make(chan struct{}, 1), indexed: make(chan *chunk, 4)}
	n.calls, n.acks, n.votes = make(chan call), make(chan ack, 64), make(chan answer, 16)
	n.sealing <- struct{}{}
	n.snapping <- struct{}{}
	n.indexing <- struct{}{}
	if err := n.start(); err != nil {
		var d *store.Damage
		if errors.As(err, &d) {
			opt.Log.Write(logs.Critical, "D2002", "", map[string]any{"byte": d.Offset})
		}
		if n.log != nil {
			n.log.Close()
		}
		if n.cpFile != nil {
			n.cpFile.Close()
		}
		if n.index != nil {
			n.index.Close()
		}
		lock.Close()
		return nil, err
	}
	n.ticker = time.NewTicker(min(200*time.Millisecond, opt.Group.Quiet/10))
	n.heard = time.Now() // perhaps we promised our silence to a leader just before the restart
	n.wait(n.quiet())
	n.publish()
	if opt.Group.Size == 1 {
		if n.ask(asking); n.fatal != nil {
			n.ticker.Stop()
			go n.run()
			n.end(true)
			return nil, n.fatal
		}
	}
	go n.run()
	return n, nil
}

func (n *Node) start() error {
	cps, err := n.openCheckpoints()
	if err != nil {
		return err
	}
	if n.opt.Group.Size > 1 {
		if n.ballot, err = readBallot(n.dir); err != nil {
			return err
		}
	}
	if len(cps) > 0 {
		n.sealed.Store(&Sealed{Checkpoint: cps[len(cps)-1]})
	}
	if n.opt.Full {
		if err := os.RemoveAll(indexDir(n.dir)); err != nil {
			return err
		}
	}
	if n.index, err = index.Open(indexDir(n.dir)); err != nil {
		return err
	}
	if n.reader, err = store.NewReader(LogPath(n.dir)); err != nil {
		return err
	}
	defer func() { n.reader.Close(); n.reader = nil }()
	if !n.opt.Full {
		n.loadSnapshot()
	}
	// Numbers newer than the index must be read again, even before the snapshot.
	covered := n.index.End()
	from := covered
	if n.snapped.Offset < from.Offset {
		from = n.snapped
	}
	next := 0
	for next < len(cps) && cps[next].Batch <= from.Seq {
		if cps[next].Batch == from.Seq && cps[next].BatchHash != from.Hash {
			return n.otherHistory(cps[next].Number)
		}
		next++
	}
	// What a checkpoint or a snapshot covers was confirmed. With one server,
	// everything that was saved is confirmed.
	sure := uint64(math.MaxUint64)
	if n.opt.Group.Size > 1 {
		sure = n.snapped.Seq
		if len(cps) > 0 {
			sure = max(sure, cps[len(cps)-1].Batch)
		}
	}
	n.known = from
	l, torn, err := store.Open(LogPath(n.dir), Shard, from, func(b *store.Batch) error {
		if b.Seq <= sure {
			n.known = b.End
		} else {
			n.tail = append(n.tail, b.End)
		}
		if b.Offset >= n.snapped.Offset {
			n.StartedAt.Batches++
			if err := n.replay(b, b.Offset >= covered.Offset); err != nil {
				return err
			}
		} else if err := n.recall(b); err != nil {
			return err
		}
		if err := n.indexNow(); err != nil {
			return err
		}
		n.sealNext(false)
		if len(n.unsealed) > 100 {
			return errors.New("many checkpoints are missing; use \"corebank rebuild\" to get this copy from the other servers again")
		}
		for next < len(cps) && cps[next].Batch == b.Seq {
			if cps[next].BatchHash != b.Hash {
				return n.otherHistory(cps[next].Number)
			}
			next++
		}
		return nil
	})
	if err != nil {
		return err
	}
	n.log = l
	l.Limit = n.opt.SegmentSize
	if next < len(cps) {
		n.opt.Log.Write(logs.Critical, "D2002", "", map[string]any{"checkpoint": cps[next].Number})
		return errors.New("the log ends before the last checkpoint: confirmed payments are missing")
	}
	if h := l.Head(); h.Offset < n.snapped.Offset || h.Offset < covered.Offset {
		return errors.New("the log ends before the last snapshot: confirmed payments are missing")
	}
	if n.core == nil {
		return errors.New("the log has no first record")
	}
	if n.G.OperatorKey != Public(n.key) {
		return errors.New("the operator key does not belong to this system")
	}
	if torn != "" {
		n.opt.Log.Write(logs.Warning, "D2009", "", nil)
	}
	if n.opt.WrapFile != nil {
		l.Use(n.opt.WrapFile)
	}
	n.now = max(n.now, l.Head().UTCms)
	n.Term = max(n.Term, n.lastTerm)
	n.sealing <- <-n.sealing
	if last := n.sealed.Load(); last != nil && last.Batch == l.Head().Seq {
		tree := NewTree(n.core.Leaves())
		if tree.Root() != last.Root {
			return errors.New("the accounts do not match the last checkpoint")
		}
		n.sealed.Store(&Sealed{Checkpoint: last.Checkpoint, Tree: tree})
	}
	n.opt.Log.Write(logs.Info, "D2007", "", map[string]any{"batches": l.Head().Seq, "entries": n.core.Entries()})
	n.lastSnap = time.Now()
	n.lastSeal = n.lastSnap
	return nil
}

func (n *Node) otherHistory(checkpoint uint64) error {
	n.opt.Log.Write(logs.Critical, "D2002", "", map[string]any{"checkpoint": checkpoint})
	return errors.New("the log does not match an earlier checkpoint: history was changed")
}

// replay carries out a stored batch again and compares every byte.
func (n *Node) replay(b *store.Batch, keep bool) error {
	bad := func(s string) error { return &store.Damage{Offset: b.Offset, Text: s} }
	var expect [][EntrySize]byte
	var at int
	var ended *Ended
	for i := range b.Records {
		r := &b.Records[i]
		if ended != nil && r.Type != store.RecEnded || ended == nil && at < len(expect) && r.Type != store.RecEntry {
			return bad("an entry is missing")
		}
		if (n.core == nil) != (r.Type == store.RecGenesis) {
			return bad("the first record must be the only genesis record")
		}
		switch r.Type {
		case store.RecGenesis:
			if err := json.Unmarshal(r.Data, &n.G); err != nil {
				return bad("bad genesis record")
			}
			c, err := ledger.New(n.G, old{n})
			if err != nil {
				return bad(err.Error())
			}
			n.core = c
		case store.RecOrder, store.RecPay:
			s, err := b.Order(i, n.G.Instance)
			if err != nil {
				return bad(err.Error())
			}
			at = 0
			if expect, err = n.core.Apply(&s.Order, s.Digest(), b.UTCms); err != nil {
				return bad("an order that must be refused: " + err.Error())
			}
			if e, ok := n.core.Ended(); ok {
				ended = &e
			}
			if s.Op == OpOpen {
				n.setKey(s.PublicKey)
			}
		case store.RecEntry:
			previous, raw, err := r.Entry()
			if err != nil || at >= len(expect) || !bytes.Equal(raw, expect[at][:]) || previous != n.core.Previous(at) {
				return bad("an entry does not follow from its order")
			}
			n.core.Placed(at, r.Loc)
			if at++; at == 1 {
				e, _, _ := DecodeEntry(raw)
				n.finished(e.Txn, keep)
			}
		case store.RecEnded:
			x, err := DecodeEnded(r.Data)
			if err != nil {
				return bad(err.Error())
			}
			if ended == nil { // no order asked for it, so the time limit did
				expect, at = nil, 0
				if n.core.Expire(x.Txn, b.UTCms) != nil {
					return bad("a hold expired that should not")
				}
				e, _ := n.core.Ended()
				ended = &e
			}
			if x != *ended {
				return bad("the end of a hold does not follow from its order")
			}
			ended = nil
			if x.State != Done {
				n.core.PlacedEnd(r.Loc)
				n.finished(x.Txn, keep)
			}
		case store.RecLeader:
			if i != 0 || len(r.Data) != 12 || binary.BigEndian.Uint64(r.Data) <= n.lastTerm {
				return bad("a leader without a new term")
			}
			n.lastTerm, n.lastFrom = binary.BigEndian.Uint64(r.Data), b.Seq
		case store.RecSeal:
			if i != len(b.Records)-1 || len(r.Data) != 8 || binary.BigEndian.Uint64(r.Data) <= n.seals {
				return bad("a checkpoint with a wrong number")
			}
			n.seals, n.sealedAt = binary.BigEndian.Uint64(r.Data), b.Seq
		default:
			return bad("unknown record")
		}
	}
	if at < len(expect) || ended != nil {
		return bad("an entry is missing")
	}
	n.now = b.UTCms
	n.batchEnd(b.End)
	if n.sealedAt == b.Seq {
		n.wantSeal(b.End)
	}
	return nil
}

// setKey notes the key of the account that was just opened.
func (n *Node) setKey(k Hash) {
	n.mu.Lock()
	n.keys[n.core.Newest()] = k
	n.mu.Unlock()
}

// --- The deciding goroutine ---

func (n *Node) run() {
	defer close(n.done)
	defer n.ticker.Stop()
	for n.fatal == nil {
		select {
		case <-n.quit:
			n.finish()
			return
		default:
			n.step(n.jobs, n.quit)
		}
	}
	n.endLead()
	n.publish()
}

// step handles one event. While a batch waits for the other servers, step runs
// without new jobs.
func (n *Node) step(jobs chan *job, quit chan struct{}) {
	select {
	case j := <-jobs:
		n.work(j)
	case c := <-n.calls:
		c.reply <- n.receive(c.m)
	case a := <-n.acks:
		n.acked(a)
	case a := <-n.votes:
		n.voted(a)
	case <-n.ticker.C:
		n.tick()
	case <-quit:
	}
}

// work decides a job together with all others that wait.
func (n *Node) work(first *job) {
	batch := append(make([]*job, 0, 64), first)
	for len(batch) < maxBatch {
		select {
		case j := <-n.jobs:
			batch = append(batch, j)
			continue
		default:
		}
		break
	}
	n.decide(batch, false)
}

// finish answers the orders that were already accepted and ends cleanly.
func (n *Node) finish() {
	select {
	case j := <-n.jobs:
		n.work(j)
	default:
	}
	if n.lead == nil || n.killed || n.fatal != nil {
		n.endLead()
		return
	}
	n.decide(nil, true)
	if n.lead != nil && n.fatal == nil {
		n.goodbye()
	}
	n.endLead()
}

// decide applies a batch in memory, has it saved, and only then answers.
func (n *Node) decide(batch []*job, seal bool) bool {
	n.deciding = true
	defer func() { n.deciding = false }()
	refuse := func(err error) bool {
		for _, j := range batch {
			j.reply <- outcome{err: err}
		}
		return false
	}
	if n.lead == nil || !n.lead.settled && len(batch) > 0 || !n.inTouch() {
		return refuse(ErrNoLeader)
	}
	n.now = max(n.now, n.opt.Clock())
	for {
		id, ok := n.core.NextExpired(n.now)
		if !ok {
			break
		}
		if n.core.Expire(id, n.now) != nil {
			break
		}
		RecordEnd(n.core, n.log)
		n.finished(id, true)
	}
	for _, j := range batch {
		if j.order == nil {
			continue
		}
		entries, err := n.core.Apply(&j.order.Order, j.digest, n.now)
		if err == nil {
			Record(n.core, n.log, j.order, entries)
			n.finished(j.order.Txn, true)
			if j.order.Op == OpFee { // the core does not remember fee numbers
				j.out.tx, j.out.known = ledger.Tx{State: Done, Loc: n.core.LastLoc()}, true
				continue
			}
		}
		id := j.order.Txn
		j.out.err = err
		j.out.tx, j.out.known = n.core.Tx(id)
		if h, open := n.core.Hold(id); open {
			j.out.held = h.UTCms
		}
		if err == nil && j.order.Op == OpOpen {
			n.setKey(j.order.PublicKey)
		}
	}
	if news := n.log.Pending() > 0 || n.log.Head().Seq > n.sealedAt; news && (seal || time.Since(n.lastSeal) >= n.opt.CheckpointEvery) {
		n.seals++
		n.sealedAt = n.log.Head().Seq + 1
		n.log.Add(store.RecSeal, binary.BigEndian.AppendUint64(nil, n.seals))
	}
	start := time.Now()
	if err := n.commit(); err != nil {
		return refuse(err)
	}
	if d := time.Since(start); d > time.Second {
		n.opt.Log.Write(logs.Warning, "D2012", "", map[string]any{"ms": d.Milliseconds()})
	}
	for _, j := range batch {
		if j.view != nil {
			j.view(n.core)
		}
		j.reply <- j.out
	}
	n.upkeep()
	return true
}

// upkeep does the work between two batches. It touches only what is confirmed.
func (n *Node) upkeep() {
	if len(n.tail) > 0 {
		return
	}
	n.sealNext(false)
	if time.Since(n.lastSnap) >= n.opt.SnapshotEvery {
		n.snapshot(false)
	}
	n.keepIndex()
}

// Record writes what the core just decided into the open batch. A replay and the
// tests depend on exactly this order.
func Record(c *ledger.Core, l *store.Log, s *SignedOrder, entries [][EntrySize]byte) {
	l.AddOrder(s)
	if _, ok := c.Ended(); ok {
		RecordEnd(c, l)
	}
	for i := range entries {
		c.Placed(i, l.AddEntry(&entries[i], c.Previous(i)))
	}
}

// RecordEnd writes the end of a hold.
func RecordEnd(c *ledger.Core, l *store.Log) {
	e, _ := c.Ended()
	b := e.Encode()
	if loc := l.Add(store.RecEnded, b[:]); e.State != Done {
		c.PlacedEnd(loc)
	}
}

func (n *Node) send(j *job) outcome {
	select {
	case <-n.quit:
		return outcome{err: ErrStopped}
	case <-n.done:
		return outcome{err: n.ended()}
	default:
	}
	select {
	case n.jobs <- j:
	default:
		return outcome{err: ErrBusy}
	}
	select {
	case o := <-j.reply:
		return o
	case <-n.done:
		select {
		case o := <-j.reply:
			return o
		default:
			return outcome{err: n.ended()}
		}
	}
}

// ended is the answer to an order after the deciding goroutine has ended.
func (n *Node) ended() error {
	switch n.fatal {
	case nil, ErrReopen:
		return ErrStopped
	}
	return ErrDisk
}

// Done is closed when the node has ended, by itself or through Close.
func (n *Node) Done() <-chan struct{} { return n.done }

// Err tells, after Done, why the node ended by itself.
func (n *Node) Err() error { return n.fatal }

// Submit checks the signatures, lets the core decide, and returns after the
// result is on disk. Sending the same order again gives the same receipt.
func (n *Node) Submit(_ context.Context, s *SignedOrder) (*Receipt, error) {
	if !n.Status().Leading {
		return nil, n.NoLeader()
	}
	var holder Hash
	if s.Role == RoleHolder && s.Op != OpOpen {
		var ok bool
		if holder, ok = n.Key(s.Account); !ok {
			return nil, ledger.ErrNoAccount
		}
	}
	if !auth.Verify(&n.G, s, holder) {
		return nil, ErrSignature
	}
	return n.decided(s)
}

// NoLeader gives the reason to refuse a request while this server does not lead.
func (n *Node) NoLeader() error {
	select {
	case <-n.done:
		return n.ended()
	default:
		return ErrNoLeader
	}
}

// decided is Submit after the signature check.
func (n *Node) decided(s *SignedOrder) (*Receipt, error) {
	j := &job{order: s, digest: s.Digest(), reply: make(chan outcome, 1)}
	o := n.send(j)
	switch o.err {
	case nil:
		return n.receipt(s, j.digest, o.tx, o.held)
	case ledger.ErrRepeat, ledger.ErrReused, ledger.ErrNumber, ledger.ErrExpired, ledger.ErrNoHold:
		return n.again(s, j.digest, o)
	}
	return nil, o.err
}

// again answers an order that was perhaps carried out before, maybe long ago.
func (n *Node) again(s *SignedOrder, digest Hash, o outcome) (*Receipt, error) {
	tx := o.tx
	if !o.known {
		row, ok, err := n.index.Find(s.Txn)
		if err != nil {
			return nil, n.unreadable(s.Txn)
		}
		if !ok {
			return nil, o.err
		}
		tx = ledger.Tx{Digest: row.Digest, Loc: row.Loc, State: Done}
		if _, err := n.log.Ended(row.Loc); err == nil {
			tx.State = Released // or expired; the receipt reads which
		}
	}
	if s.Op == OpCommit || s.Op == OpRelease {
		if tx.State == Held {
			return nil, o.err
		}
		r, err := n.receipt(s, digest, tx, 0)
		if err != nil {
			return nil, err
		}
		by := r.Account
		if tx.State != Done {
			e, err := n.log.Ended(tx.Loc)
			if err != nil {
				return nil, n.unreadable(s.Txn)
			}
			by = e.By
		}
		want := Done
		if s.Op == OpRelease {
			want = Released
		}
		if r.State != want.String() || by != s.Account {
			return nil, ledger.ErrNoHold
		}
		r.Repeated = true
		return r, nil
	}
	if tx.Digest != digest.Short() {
		return nil, ledger.ErrReused
	}
	r, err := n.receipt(s, digest, tx, o.held)
	if err == nil {
		r.Repeated = true
	}
	return r, err
}

// unreadable is the answer when a stored result cannot be read. While the server
// closes its files that is normal; at any other time the disk is broken.
func (n *Node) unreadable(id ID) error {
	select {
	case <-n.quit:
		return ErrStopped
	default:
		n.opt.Log.Write(logs.Critical, "D2013", id.String(), nil)
		return ErrDisk
	}
}

// receipt reads the result back from the disk and signs it.
func (n *Node) receipt(s *SignedOrder, digest Hash, tx ledger.Tx, held int64) (*Receipt, error) {
	r := &Receipt{Txn: s.Txn, Order: digest, State: tx.State.String(), UTCms: held, Account: s.Account}
	fail := func() (*Receipt, error) {
		return nil, n.unreadable(s.Txn)
	}
	switch tx.State {
	case Done:
		e, h, _, err := n.log.Entry(tx.Loc)
		if err != nil || e.Txn != s.Txn {
			return fail()
		}
		r.UTCms, r.Account, r.Entries[0] = e.UTCms, e.Account, h
		if e.Direction == Debit {
			if e, r.Entries[1], _, err = n.log.Entry(tx.Loc + store.EntryStep); err != nil || e.Txn != s.Txn {
				return fail()
			}
		}
	case Released, Expired:
		e, err := n.log.Ended(tx.Loc)
		if err != nil || e.Txn != s.Txn {
			return fail()
		}
		r.UTCms, r.State = e.UTCms, e.State.String()
	}
	r.Sign(n.key)
	return r, nil
}

// Key gives the public key of an account.
func (n *Node) Key(a AccountNo) (Hash, bool) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	k, ok := n.keys[a]
	return k, ok
}

// View runs fn between two batches. fn must be short and must not keep the core.
func (n *Node) View(fn func(*ledger.Core)) error {
	return n.send(&job{view: fn, reply: make(chan outcome, 1)}).err
}

// StatementLine is an entry with its hash.
type StatementLine struct {
	Entry
	Hash Hash
}

// Statement gives entries of one account, newest first. It begins at the newest
// entry, or at a place that an earlier call gave as next. next is 0 at the end.
func (n *Node) Statement(a AccountNo, from int64, limit int) (out []StatementLine, next int64, err error) {
	if from == 0 {
		err = n.View(func(c *ledger.Core) {
			x, _ := c.Account(a)
			from = x.Loc
		})
		if err != nil {
			return nil, 0, err
		}
	}
	for from != 0 && len(out) < limit {
		e, h, previous, err := n.log.Entry(from)
		if err != nil || e.Account != a {
			return nil, 0, ErrPlace
		}
		out, from = append(out, StatementLine{e, h}), previous
	}
	return out, from, nil
}

// Now is the server's UTC time in ms.
func (n *Node) Now() int64 { return n.opt.Clock() }

// Close finishes waiting orders, seals a last checkpoint and frees the folder.
func (n *Node) Close() { n.end(false) }

// Kill drops everything at once, like a crash. Only for tests.
func (n *Node) Kill() { n.end(true) }

func (n *Node) end(kill bool) {
	n.stopped.Do(func() {
		n.killed = kill
		close(n.quit)
		<-n.done
		n.senders.Wait()
		clean := !kill && n.fatal == nil
		if clean && len(n.tail) == 0 {
			n.sealNext(true)
			n.snapshot(true)
		}
		<-n.snapping // a snapshot may still wait for a checkpoint
		<-n.sealing
		<-n.indexing
		n.index.Close()
		if n.cut != nil {
			if err := n.log.Cut(*n.cut); err != nil {
				n.opt.Log.Write(logs.Critical, "D2010", "", nil)
			}
		} else {
			n.log.Close()
		}
		n.cpFile.Close()
		if clean {
			n.opt.Log.Write(logs.Info, "D2008", "", nil)
		}
		n.lock.Close()
	})
}
