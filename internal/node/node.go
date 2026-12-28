// Package node runs one shard: one goroutine decides, in order, and one disk
// write confirms many orders at once.
package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"corebank/internal/auth"
	. "corebank/internal/format"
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
	ErrDisk      = &ledger.Error{Code: "unknown_outcome", Text: "the disk failed; send the same order again later to learn the outcome"}
)

// Options for Open. The zero value is right for normal use.
type Options struct {
	Clock           func() int64 // UTC ms
	CheckpointEvery time.Duration
	NoSync          bool // for speed tests only
	WrapFile        func(store.File) store.File
	Log             *logs.Writer
}

// Node is a running shard.
type Node struct {
	G       Genesis
	opt     Options
	dir     string
	key     ed25519.PrivateKey
	lock    *os.File
	log     *store.Log
	core    *ledger.Core
	offsets []int64 // file position of every entry
	now     int64

	mu   sync.RWMutex
	keys map[AccountNo]Hash

	jobs    chan *job
	quit    chan struct{}
	done    chan struct{}
	stopped sync.Once

	sealed   atomic.Pointer[Sealed]
	sealing  chan struct{} // holds one token while no checkpoint is being made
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
	tx      ledger.Tx
	account AccountNo
	offs    [2]int64
	err     error
}

// Init creates a new, empty system and its keys.
func Init(dir, currency string, fees FeeTable, yearlyLimit int64, now int64) (*Genesis, error) {
	if _, err := os.Stat(LogPath(dir)); err == nil {
		return nil, errors.New("there is already a system in " + dir)
	}
	if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
		return nil, err
	}
	g := &Genesis{Format: 1, Instance: NewID(), Currency: currency, CreatedUTCms: now,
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
	g.OperatorKey, g.CourtKey = pub["operator"], pub["court"]
	g.IssuerKeys = [2]Hash{pub["issuer1"], pub["issuer2"]}
	g.FeeServerKeys = [2]Hash{pub["fee1"], pub["fee2"]}
	g.IssuanceAccount = AccountCandidate(g.Instance, ID{1}, Hash{}, 0)
	g.FeeAccount = AccountCandidate(g.Instance, ID{2}, Hash{}, 0)
	if err := g.Check(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(g)
	if err != nil {
		return nil, err
	}
	l, _, err := store.Open(LogPath(dir), Shard, func(*store.Batch) error { return errors.New("not empty") })
	if err != nil {
		return nil, err
	}
	defer l.Close()
	l.Add(store.RecGenesis, b)
	if err := l.Commit(now); err != nil {
		return nil, err
	}
	return g, SyncDir(dir)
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

// Open replays the log, checks it against the checkpoints and starts the shard.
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
	n := &Node{opt: opt, dir: dir, key: key, lock: lock, keys: map[AccountNo]Hash{},
		jobs: make(chan *job, 2*maxBatch), quit: make(chan struct{}), done: make(chan struct{}),
		sealing: make(chan struct{}, 1)}
	n.sealing <- struct{}{}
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
		lock.Close()
		return nil, err
	}
	go n.run()
	return n, nil
}

func (n *Node) start() error {
	cps, err := n.openCheckpoints()
	if err != nil {
		return err
	}
	next := 0
	l, torn, err := store.Open(LogPath(n.dir), Shard, func(b *store.Batch) error {
		if err := n.replay(b); err != nil {
			return err
		}
		for next < len(cps) && cps[next].Batch == b.Seq {
			if cps[next].BatchHash != b.Hash {
				n.opt.Log.Write(logs.Critical, "D2002", "", map[string]any{"checkpoint": cps[next].Number})
				return errors.New("the log does not match an earlier checkpoint: history was changed")
			}
			next++
		}
		return nil
	})
	if err != nil {
		return err
	}
	n.log = l
	if next < len(cps) {
		n.opt.Log.Write(logs.Critical, "D2002", "", map[string]any{"checkpoint": cps[next].Number})
		return errors.New("the log ends before the last checkpoint: confirmed payments are missing")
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
		l.F = n.opt.WrapFile(l.F)
	}
	if n.opt.NoSync {
		l.F = noSync{l.F}
	}
	seq, _, _ := l.Head()
	if len(cps) > 0 {
		last := cps[len(cps)-1]
		s := &Sealed{Checkpoint: last}
		if last.Batch == seq {
			s.Tree = NewTree(n.core.Leaves())
			if s.Tree.Root() != last.Root {
				return errors.New("the accounts do not match the last checkpoint")
			}
		}
		n.sealed.Store(s)
	}
	n.opt.Log.Write(logs.Info, "D2007", "", map[string]any{"batches": seq, "entries": n.core.Entries()})
	n.seal(true)
	return nil
}

type noSync struct{ store.File }

func (noSync) Sync() error { return nil }

// replay carries out a stored batch again and compares every byte.
func (n *Node) replay(b *store.Batch) error {
	bad := func(s string) error { return &store.Damage{Offset: b.Offset, Text: s} }
	var expect [][EntrySize]byte
	for _, r := range b.Records {
		if len(expect) > 0 && r.Type != store.RecEntry {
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
			c, err := ledger.New(n.G)
			if err != nil {
				return bad(err.Error())
			}
			n.core = c
			n.keys[n.G.FeeAccount] = n.G.OperatorKey
		case store.RecOrder:
			s, err := DecodeSignedOrder(r.Data)
			if err != nil {
				return bad(err.Error())
			}
			if expect, err = n.core.Apply(&s.Order, s.Digest(), b.UTCms); err != nil {
				return bad("an order that must be refused: " + err.Error())
			}
			if s.Op == OpOpen {
				n.keys[n.opened(s.Txn)] = s.PublicKey
			}
		case store.RecEntry:
			if len(expect) == 0 || !bytes.Equal(r.Data, expect[0][:]) {
				return bad("an entry does not follow from its order")
			}
			expect = expect[1:]
			n.offsets = append(n.offsets, r.Offset)
		case store.RecExpired:
			if len(r.Data) != len(ID{}) || n.core.Expire(ID(r.Data), b.UTCms) != nil {
				return bad("a hold expired that should not")
			}
		default:
			return bad("unknown record")
		}
	}
	if len(expect) > 0 {
		return bad("an entry is missing")
	}
	n.now = b.UTCms
	return nil
}

func (n *Node) opened(id ID) AccountNo {
	t, _ := n.core.Tx(id)
	return n.core.Number(t.Payer)
}

// --- The deciding goroutine ---

func (n *Node) run() {
	defer close(n.done)
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	batch := make([]*job, 0, maxBatch)
	for {
		batch = batch[:0]
		select {
		case j := <-n.jobs:
			batch = append(batch, j)
		case <-tick.C:
		case <-n.quit:
			for { // orders already accepted still get their answer
				select {
				case j := <-n.jobs:
					batch = append(batch, j)
					continue
				default:
				}
				break
			}
			if len(batch) > 0 {
				n.decide(batch)
			}
			return
		}
	fill:
		for len(batch) < maxBatch {
			select {
			case j := <-n.jobs:
				batch = append(batch, j)
			default:
				break fill
			}
		}
		if !n.decide(batch) {
			n.refuseAll()
			return
		}
		if time.Since(n.lastSeal) >= n.opt.CheckpointEvery {
			n.seal(false)
		}
	}
}

// decide applies a batch in memory, writes it once, and only then answers.
func (n *Node) decide(batch []*job) bool {
	n.now = max(n.now, n.opt.Clock())
	for {
		id, ok := n.core.NextExpired(n.now)
		if !ok {
			break
		}
		if n.core.Expire(id, n.now) != nil {
			break
		}
		n.log.Add(store.RecExpired, id[:])
	}
	for _, j := range batch {
		if j.order == nil {
			continue
		}
		entries, err := n.core.Apply(&j.order.Order, j.digest, n.now)
		if err != nil && err != ledger.ErrRepeat {
			j.out.err = err
			continue
		}
		if err == nil {
			n.log.AddOrder(j.order)
			for i := range entries {
				n.offsets = append(n.offsets, n.log.Add(store.RecEntry, entries[i][:]))
			}
		}
		j.out = n.outcome(j.order.Txn)
		j.out.err = err
		if err == nil && j.order.Op == OpOpen {
			n.mu.Lock()
			n.keys[j.out.account] = j.order.PublicKey
			n.mu.Unlock()
		}
	}
	start := time.Now()
	if err := n.log.Commit(n.now); err != nil {
		n.opt.Log.Write(logs.Critical, "D2010", "", nil)
		for _, j := range batch {
			j.reply <- outcome{err: ErrDisk}
		}
		return false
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
	return true
}

func (n *Node) outcome(id ID) (o outcome) {
	t, _ := n.core.Tx(id)
	o.tx, o.account = t, n.core.Number(t.Payer)
	if t.Entry > 0 {
		o.offs[0] = n.offsets[t.Entry-1]
		if t.Two {
			o.offs[1] = n.offsets[t.Entry]
		}
	}
	return o
}

func (n *Node) refuseAll() {
	for {
		select {
		case j := <-n.jobs:
			j.reply <- outcome{err: ErrDisk}
		case <-n.quit:
			return
		}
	}
}

func (n *Node) send(j *job) outcome {
	select {
	case <-n.quit:
		return outcome{err: ErrStopped}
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
			return outcome{err: ErrStopped}
		}
	}
}

// Submit checks the signatures, lets the core decide, and returns after the
// result is on disk. Sending the same order again gives the same receipt.
func (n *Node) Submit(_ context.Context, s *SignedOrder) (*Receipt, error) {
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

// decided is Submit after the signature check.
func (n *Node) decided(s *SignedOrder) (*Receipt, error) {
	j := &job{order: s, digest: s.Digest(), reply: make(chan outcome, 1)}
	o := n.send(j)
	if o.err != nil && o.err != ledger.ErrRepeat {
		return nil, o.err
	}
	r := &Receipt{Txn: s.Txn, Order: j.digest, State: o.tx.State.String(), UTCms: o.tx.UTCms, Account: o.account, Repeated: o.err != nil}
	for i, off := range o.offs {
		if off == 0 {
			continue
		}
		_, h, err := n.log.Entry(off)
		if err != nil {
			n.opt.Log.Write(logs.Critical, "D2013", s.Txn.String(), nil)
			return nil, ErrDisk
		}
		r.Entries[i] = h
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

// Statement gives entries of one account, newest first, below position before.
func (n *Node) Statement(a AccountNo, before uint64, limit int) ([]StatementLine, error) {
	var offs []int64
	err := n.View(func(c *ledger.Core) {
		for _, i := range c.History(a, before, limit) {
			offs = append(offs, n.offsets[i])
		}
	})
	if err != nil {
		return nil, err
	}
	out := make([]StatementLine, 0, len(offs))
	for _, off := range offs {
		e, h, err := n.log.Entry(off)
		if err != nil {
			n.opt.Log.Write(logs.Critical, "D2013", "", nil)
			return nil, err
		}
		out = append(out, StatementLine{e, h})
	}
	return out, nil
}

// Now is the server's UTC time in ms.
func (n *Node) Now() int64 { return n.opt.Clock() }

// Close finishes waiting orders, seals a last checkpoint and frees the folder.
func (n *Node) Close() {
	n.stopped.Do(func() {
		close(n.quit)
		<-n.done
		if !n.log.Broken() {
			n.seal(true)
		}
		<-n.sealing
		n.log.Close()
		n.cpFile.Close()
		n.opt.Log.Write(logs.Info, "D2008", "", nil)
		n.lock.Close()
	})
}

// Kill drops everything at once, like a crash. Only for tests.
func (n *Node) Kill() {
	n.stopped.Do(func() {
		close(n.quit)
		<-n.done
		<-n.sealing
		n.log.Close()
		n.cpFile.Close()
		n.lock.Close()
	})
}
