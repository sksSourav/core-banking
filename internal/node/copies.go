package node

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	. "corebank/internal/format"
	"corebank/internal/ledger"
	"corebank/internal/logs"
	"corebank/internal/store"
)

// This file keeps the same ledger on several servers. It follows Raft (Ongaro
// and Ousterhout, 2014) with one difference: the batches are already chained by
// hashes, so one hash shows that two servers have the same history.
//
//   - One server leads. It alone puts orders in a row and answers people.
//   - A batch is confirmed when more than half of the servers have saved it.
//     Only then does the leader answer. With five servers that is three.
//   - There is at most one unconfirmed batch on its way at any time.
//   - Every other server carries out each order again before it saves the batch.
//     If its result differs in one byte, it does not save it and stops.
//   - When the leader is silent, the others choose a new one. Each server gives
//     one vote per term, and only to a server that has at least as much history.
//     So the new leader always has every confirmed batch.
//   - A leader that cannot reach more than half of the servers stops answering
//     before the others can choose a new one.
//
// A system on one server uses the same code; there, one is already more than half.

// Group is the set of servers that hold the same ledger.
type Group struct {
	Self  int // 1 to Size
	Size  int
	Call  func(ctx context.Context, to int, m *Message) (*Message, error)
	Quiet time.Duration // silence after which a leader is replaced; 1 s if zero
	Delay time.Duration // only for measurements: pretend that every answer takes this much longer
}

// Kinds of messages.
const (
	AskVote   = 1 // would you vote for me? Changes nothing.
	Vote      = 2 // vote for me
	Save      = 3 // save these batches; without batches: I still lead
	Goodbye   = 4 // I lead no longer
	batchSize = 4 << 20
)

// Message is what the servers send each other, and also the answer to it.
type Message struct {
	Kind     uint8
	From     int
	Term     uint64
	Instance ID
	UTCms    int64 // the clock of the server that asks

	At       store.Cursor // Save: the batches follow this place. Vote: the end of my ledger.
	LastTerm uint64       // Vote: the term of my last batch
	Data     []byte
	Commit   uint64 // Save: everything up to this batch is confirmed

	OK    bool
	Head  store.Cursor // refused Save: the end of my ledger
	Known store.Cursor // refused Save: the last batch I know to be confirmed
}

var (
	ErrNoLeader = &ledger.Error{Code: "no_leader", Text: "this server does not lead now; send the same order again in a moment"}
	ErrUnsure   = &ledger.Error{Code: "unknown_outcome", Text: "too few servers answered; send the same order again to learn the outcome"}

	// ErrReopen means that this server had saved a batch that was never
	// confirmed. It has removed the batch and must be opened again.
	ErrReopen = errors.New("an unconfirmed batch was removed; open the server again")
	// ErrHistory means that this server's confirmed history differs from the leader's.
	ErrHistory = errors.New("this copy has a different history than the leader")
)

const (
	follower = iota
	asking
	candidate
	leader
)

// Status is what a server knows about the group.
type Status struct {
	Self, Size int
	Leading    bool
	Leader     int // 0 if unknown
	Term       uint64
	Commit     uint64      // last confirmed batch
	Copies     []CopyState // only on the leader
}

// CopyState is one server as the leader sees it.
type CopyState struct {
	ID     int    `json:"server"`
	Leader bool   `json:"leader"`
	Seen   bool   `json:"seen"`   // it answered lately
	Behind uint64 `json:"behind"` // confirmed batches that it has not saved yet
}

// ballot is what a server must never forget, or it could vote twice.
type ballot struct {
	Term uint64 `json:"term"`
	For  int    `json:"voted_for"`
	// Joining is set when the ledger was deleted. The server may have confirmed
	// batches that it no longer has, so it must not vote until it caught up.
	Joining bool `json:"joining,omitempty"`
}

func ballotPath(dir string) string { return filepath.Join(dir, "vote.json") }

func readBallot(dir string) (b ballot, err error) {
	raw, err := os.ReadFile(ballotPath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return ballot{Joining: true}, nil // nobody knows what it promised
	}
	if err == nil {
		err = json.Unmarshal(raw, &b)
	}
	return b, err
}

func writeBallot(dir string, b ballot) error {
	raw, _ := json.Marshal(b)
	path := ballotPath(dir)
	f, err := os.OpenFile(path+".new", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(raw, '\n')); err != nil {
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
	return store.SyncDir(dir)
}

type (
	call struct {
		m     *Message
		reply chan *Message
	}
	answer struct { // to a vote
		round uint64
		from  int
		m     *Message
	}
	ack struct {
		l     *leading
		from  int
		seq   uint64 // saved up to here
		term  uint64
		asked time.Time // when the question was sent
	}
)

// copies is the part of a Node that belongs to the deciding goroutine.
type copies struct {
	ballot
	role     int
	leader   int
	heard    time.Time // last sign of life of the leader
	deadline time.Time // when to ask for votes
	round    uint64    // counts the questions for votes, so that late answers are ignored
	yes      map[int]bool
	lastTerm uint64 // term of the last batch
	lastFrom uint64 // first batch of that term

	clockNoted time.Time

	known store.Cursor   // last batch known to be confirmed
	tail  []store.Cursor // ends of the batches after it
	lead  *leading

	calls  chan call
	acks   chan ack
	votes  chan answer
	status atomic.Pointer[Status]
}

// leading is the state of one time as leader.
type leading struct {
	term    uint64
	settled bool // the first batch of this term is confirmed
	peers   []*peer
	alive   atomic.Int64 // the deciding goroutine was here (UTC ms)
	stop    context.CancelFunc

	mu       sync.Mutex
	from, to store.Cursor // the newest batch
	data     []byte
	commit   uint64
}

type peer struct {
	id   int
	wake chan struct{}
	// Only the deciding goroutine uses these.
	saved  uint64
	seen   time.Time
	caught time.Time // when it last had everything confirmed
	warned bool
}

func (n *Node) quiet() time.Duration { return n.opt.Group.Quiet }
func (n *Node) most() int            { return n.opt.Group.Size/2 + 1 }

func (n *Node) wait(from time.Duration) {
	q := n.quiet()
	n.deadline = time.Now().Add(from + rand.N(q))
}

// saveBallot must succeed before a promise is given to anyone.
func (n *Node) saveBallot(b ballot) bool {
	if n.opt.Group.Size > 1 || b.Joining != n.Joining {
		if err := writeBallot(n.dir, b); err != nil {
			n.opt.Log.Write(logs.Critical, "D2010", "", nil)
			n.fatal = ErrDisk
			return false
		}
	}
	n.ballot = b
	return true
}

// follow makes this server a follower, perhaps in a newer term.
func (n *Node) follow(term uint64, leader int) bool {
	n.endLead()
	n.role, n.leader = follower, leader
	if term > n.Term && !n.saveBallot(ballot{Term: term, Joining: n.Joining}) {
		return false
	}
	n.publish()
	return true
}

func (n *Node) endLead() {
	if n.lead != nil {
		n.lead.stop()
		n.lead = nil
		n.wait(n.quiet())
	}
}

func (n *Node) publish() {
	g := n.opt.Group
	s := &Status{Self: g.Self, Size: g.Size, Leader: n.leader, Term: n.Term, Commit: n.known.Seq}
	if l := n.lead; l != nil && l.settled && n.fatal == nil {
		s.Leading = true
		for i := 1; i <= g.Size; i++ {
			c := CopyState{ID: i, Leader: i == g.Self, Seen: i == g.Self}
			for _, p := range l.peers {
				if p.id == i {
					c.Seen = time.Since(p.seen) < 2*n.quiet()
					if p.saved < n.known.Seq {
						c.Behind = n.known.Seq - p.saved
					}
				}
			}
			s.Copies = append(s.Copies, c)
		}
	}
	n.status.Store(s)
}

// Status tells who leads.
func (n *Node) Status() Status { return *n.status.Load() }

// Receive answers a message from another server.
func (n *Node) Receive(ctx context.Context, m *Message) (*Message, error) {
	c := call{m, make(chan *Message, 1)}
	select {
	case n.calls <- c:
	case <-n.done:
		return nil, ErrStopped
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case r := <-c.reply:
		return r, nil
	case <-n.done:
		return nil, ErrStopped
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (n *Node) receive(m *Message) *Message {
	r := &Message{Kind: m.Kind, From: n.opt.Group.Self, Instance: n.G.Instance}
	if m.Instance == n.G.Instance && m.From >= 1 && m.From <= n.opt.Group.Size && m.From != n.opt.Group.Self {
		// A server whose clock is wrong must not lead: it would refuse good orders
		// and give entries a wrong time.
		if d := m.UTCms - n.opt.Clock(); d > maxApart || d < -maxApart {
			if time.Since(n.clockNoted) > time.Minute {
				n.clockNoted = time.Now()
				n.opt.Log.Write(logs.Error, "D2019", "", map[string]any{"server": m.From, "ahead_ms": d})
			}
			r.Term = n.Term
			return r
		}
		switch m.Kind {
		case AskVote, Vote:
			r.OK = n.vote(m)
		case Save:
			n.save(m, r)
		case Goodbye:
			if m.Term == n.Term && m.From == n.leader {
				n.leader, n.heard = 0, time.Time{}
				n.deadline = time.Now().Add(rand.N(n.quiet() / 3))
				n.publish()
			}
		}
	}
	r.Term = n.Term
	return r
}

// vote decides whether to vote for another server.
func (n *Node) vote(m *Message) bool {
	if n.Joining || m.Term < n.Term || m.Term == n.Term && (m.Kind == AskVote || n.For != 0 && n.For != m.From) {
		return false
	}
	// A leader that works is not replaced. The leader counts on this silence
	// when it answers questions about balances.
	if n.lead != nil && n.inTouch() || time.Since(n.heard) < n.quiet() {
		return false
	}
	if head := n.log.Head(); m.LastTerm < n.lastTerm || m.LastTerm == n.lastTerm && m.At.Seq < head.Seq {
		return false // I have batches that it does not have
	}
	if m.Kind == AskVote {
		return true
	}
	if !n.follow(m.Term, 0) || !n.saveBallot(ballot{Term: m.Term, For: m.From, Joining: n.Joining}) {
		return false
	}
	n.wait(n.quiet())
	return true
}

// save handles what the leader sends.
func (n *Node) save(m, r *Message) {
	if m.Term < n.Term || m.Term == n.Term && n.lead != nil {
		return
	}
	if (m.Term > n.Term || n.role != follower || n.leader != m.From) && !n.follow(m.Term, m.From) {
		return
	}
	defer func() {
		n.heard = time.Now()
		n.wait(n.quiet())
	}()
	r.Head, r.Known = n.log.Head(), n.known
	if !n.log.Has(m.At) {
		return
	}
	// Everything up to m.At is the same as on the leader.
	n.confirm(min(m.Commit, m.At.Seq))
	at, data := m.At, m.Data
	for len(data) > 0 && at.Offset < n.log.Head().Offset {
		next, err := store.Next(at, data)
		if err != nil {
			return
		}
		if !n.log.Has(next) { // the leader has something else in this place
			if at.Seq < n.known.Seq {
				n.opt.Log.Write(logs.Critical, "D2002", "", map[string]any{"batch": at.Seq + 1})
				n.fatal = ErrHistory
				return
			}
			n.opt.Log.Write(logs.Warning, "D2018", "", map[string]any{"batches": n.log.Head().Seq - at.Seq})
			n.cut, n.fatal = &at, ErrReopen
			return
		}
		data = data[next.Offset-at.Offset:]
		at = next
	}
	if len(data) > 0 {
		var wrong error
		err := n.log.Append(data, func(b *store.Batch) error {
			if wrong = n.replay(b, true); wrong == nil {
				n.tail = append(n.tail, b.End)
			}
			return wrong
		})
		if err != nil {
			if wrong != nil {
				n.opt.Log.Write(logs.Critical, "D2020", "", map[string]any{"batch": n.log.Head().Seq + 1})
				n.fatal = wrong
			} else {
				n.opt.Log.Write(logs.Critical, "D2010", "", nil)
				n.fatal = ErrDisk
			}
			return
		}
		at = n.log.Head()
	}
	n.confirm(min(m.Commit, at.Seq))
	if n.Joining && n.lastTerm == m.Term && n.lastFrom <= n.known.Seq {
		// A batch of the present leader is confirmed and saved here, so
		// everything that this server ever promised is here again.
		if !n.saveBallot(ballot{Term: n.Term, For: n.For}) {
			return
		}
	}
	r.OK = true
}

// maxApart is how many milliseconds another server's clock may differ from ours.
const maxApart = 5_000

// confirm notes that everything up to a batch is on enough servers.
func (n *Node) confirm(seq uint64) {
	i := 0
	for i < len(n.tail) && n.tail[i].Seq <= seq {
		n.known = n.tail[i]
		i++
	}
	if i > 0 {
		n.tail = slices.Delete(n.tail, 0, i)
		n.upkeep()
		n.publish()
	}
}

// --- Elections ---

func (n *Node) tick() {
	if l := n.lead; l != nil {
		l.alive.Store(time.Now().UnixMilli())
		if !n.inTouch() {
			n.opt.Log.Write(logs.Error, "D2017", "", nil)
			n.follow(n.Term, 0)
			return
		}
		n.lookAtPeers(l)
		n.publish()
		if l.settled && !n.deciding {
			n.decide(nil, false)
		}
		return
	}
	n.upkeep()
	if time.Now().After(n.deadline) && !n.Joining {
		n.ask(asking)
	}
}

// ask begins a question to all servers: first only whether they would vote, so
// that a server with a bad connection does not disturb the others, then for the
// real vote.
func (n *Node) ask(role int) {
	term, kind := n.Term+1, uint8(AskVote)
	if role == candidate {
		if !n.saveBallot(ballot{Term: term, For: n.opt.Group.Self}) {
			return
		}
		kind = Vote
	}
	n.role, n.leader = role, 0
	n.round++
	n.yes = map[int]bool{n.opt.Group.Self: true}
	n.wait(n.quiet())
	n.publish()
	if n.counted() {
		return
	}
	m := &Message{Kind: kind, From: n.opt.Group.Self, Term: term, Instance: n.G.Instance, UTCms: n.opt.Clock(), At: n.log.Head(), LastTerm: n.lastTerm}
	round := n.round
	for i := 1; i <= n.opt.Group.Size; i++ {
		if i == n.opt.Group.Self {
			continue
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), n.quiet())
			defer cancel()
			if r, err := n.opt.Group.Call(ctx, i, m); err == nil {
				select {
				case n.votes <- answer{round, i, r}:
				case <-n.done:
				}
			}
		}()
	}
}

func (n *Node) voted(a answer) {
	if a.round != n.round || n.role != asking && n.role != candidate {
		return
	}
	if a.m.Term > n.Term {
		n.follow(a.m.Term, 0)
		return
	}
	if a.m.OK {
		n.yes[a.from] = true
		n.counted()
	}
}

// counted goes on when more than half said yes.
func (n *Node) counted() bool {
	if len(n.yes) < n.most() {
		return false
	}
	if n.role == asking {
		n.ask(candidate)
	} else {
		n.begin()
	}
	return true
}

// --- Leading ---

// begin starts to lead. The first batch says so in the ledger. When it is
// confirmed, every batch before it is confirmed too.
func (n *Node) begin() {
	g := n.opt.Group
	n.role, n.leader = leader, g.Self
	ctx, stop := context.WithCancel(context.Background())
	l := &leading{term: n.Term, stop: stop, commit: n.known.Seq}
	head := n.log.Head()
	l.from, l.to = head, head
	now := time.Now()
	l.alive.Store(now.UnixMilli())
	for i := 1; i <= g.Size; i++ {
		if i != g.Self {
			l.peers = append(l.peers, &peer{id: i, wake: make(chan struct{}, 1), seen: now, caught: now})
		}
	}
	n.lead = l
	if g.Size > 1 {
		n.opt.Log.Write(logs.Warning, "D2004", "", map[string]any{"server": g.Self, "term": n.Term})
	}
	for _, p := range l.peers {
		n.senders.Add(1)
		go func() {
			defer n.senders.Done()
			n.supply(ctx, l, p, head)
		}()
	}
	b := binary.BigEndian.AppendUint64(nil, n.Term)
	n.log.Add(store.RecLeader, binary.BigEndian.AppendUint32(b, uint32(g.Self)))
	n.lastTerm, n.lastFrom = n.Term, n.log.Head().Seq+1
	if n.decide(nil, true) && n.lead == l {
		l.settled = true
		n.publish()
	}
}

// commit saves the open batch here and on enough other servers.
func (n *Node) commit() error {
	l := n.lead
	before := n.log.Head()
	err := n.log.Commit(n.now, func(from store.Cursor, data []byte, to store.Cursor) {
		l.mu.Lock()
		l.from, l.data, l.to = from, data, to
		l.mu.Unlock()
		l.wakeAll()
	})
	if err != nil {
		n.opt.Log.Write(logs.Critical, "D2010", "", nil)
		n.fatal = ErrDisk
		return ErrDisk
	}
	head := n.log.Head()
	if head == before {
		return nil
	}
	n.batchEnd(head)
	n.tail = append(n.tail, head)
	if n.sealedAt == head.Seq {
		n.wantSeal(head)
	}
	n.count(l)
	for n.known.Seq < head.Seq {
		if n.lead != l || n.fatal != nil {
			return ErrUnsure
		}
		n.step(nil, nil)
	}
	return nil
}

func (l *leading) wakeAll() {
	for _, p := range l.peers {
		select {
		case p.wake <- struct{}{}:
		default:
		}
	}
}

func (n *Node) acked(a ack) {
	if a.term > n.Term {
		n.follow(a.term, 0)
		return
	}
	if a.l != n.lead {
		return
	}
	for _, p := range a.l.peers {
		if p.id == a.from {
			p.saved = max(p.saved, a.seq)
			if a.asked.After(p.seen) {
				p.seen = a.asked
			}
		}
	}
	n.count(a.l)
}

// count finds the newest batch that enough servers have saved. The first batch
// of a leader is always the newest one it waits for, so batches of earlier terms
// are never confirmed by counting alone.
func (n *Node) count(l *leading) {
	saved := []uint64{n.log.Head().Seq}
	for _, p := range l.peers {
		saved = append(saved, p.saved)
	}
	slices.Sort(saved)
	seq := saved[len(saved)-n.most()]
	if len(n.tail) == 0 || seq < n.tail[len(n.tail)-1].Seq {
		return
	}
	l.mu.Lock()
	l.commit = seq
	l.mu.Unlock()
	n.confirm(seq)
}

// inTouch reports whether more than half of the servers answered so lately that
// none of them can have voted for another leader yet.
func (n *Node) inTouch() bool {
	ok := 1
	for _, p := range n.lead.peers {
		if time.Since(p.seen) < n.quiet()*9/10 {
			ok++
		}
	}
	return ok >= n.most()
}

// lookAtPeers warns once when a copy stays behind.
func (n *Node) lookAtPeers(l *leading) {
	for _, p := range l.peers {
		if p.saved >= n.known.Seq && time.Since(p.seen) < 2*n.quiet() {
			p.caught, p.warned = time.Now(), false
		} else if d := time.Since(p.caught); d > 5*n.quiet() && !p.warned {
			p.warned = true
			n.opt.Log.Write(logs.Warning, "D2001", "", map[string]any{"copy": p.id, "behind_ms": d.Milliseconds()})
		}
	}
}

// supply sends one other server everything it does not have, and a sign of life
// when there is nothing to send.
func (n *Node) supply(ctx context.Context, l *leading, p *peer, next store.Cursor) {
	g := n.opt.Group
	beat := time.NewTimer(0)
	defer beat.Stop()
	apart := false
	for {
		l.mu.Lock()
		from, to, data, commit := l.from, l.to, l.data, l.commit
		l.mu.Unlock()
		if next.Offset >= to.Offset {
			select {
			case <-ctx.Done():
				return
			case <-p.wake:
				continue
			case <-beat.C:
			}
			if time.Since(time.UnixMilli(l.alive.Load())) > 2*n.quiet() {
				beat.Reset(n.quiet() / 8)
				continue // the deciding goroutine hangs, so another server should lead
			}
		}
		m := &Message{Kind: Save, From: g.Self, Term: l.term, Instance: n.G.Instance, UTCms: n.opt.Clock(), At: next, Commit: commit}
		end := next
		switch {
		case next.Offset >= to.Offset:
		case next == from:
			m.Data, end = data, to
		default:
			var err error
			if m.Data, end, err = n.log.Batches(next, batchSize); err != nil {
				m.Data, end = nil, next // the newest batch is still being saved here
			}
		}
		asked := time.Now()
		c, cancel := context.WithTimeout(ctx, max(5*n.quiet(), time.Second))
		r, err := g.Call(c, p.id, m)
		cancel()
		beat.Reset(n.quiet() / 8)
		pause := time.Duration(0)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			pause = n.quiet() / 8
		case r.Term > l.term:
			n.tell(ctx, ack{l: l, from: p.id, term: r.Term})
			return
		case r.OK:
			next, apart = end, false
			n.tell(ctx, ack{l: l, from: p.id, seq: next.Seq, asked: asked})
		default:
			switch { // where do our histories part?
			case r.Head == next: // it refuses the batch itself
				pause = n.quiet() / 8
			case n.log.Has(r.Head):
				next = r.Head
			case n.log.Has(r.Known):
				next = r.Known
			default:
				if !apart {
					apart = true
					n.opt.Log.Write(logs.Critical, "D2021", "", map[string]any{"copy": p.id})
				}
				pause = n.quiet()
			}
		}
		if pause > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(pause):
			}
		}
	}
}

func (n *Node) tell(ctx context.Context, a ack) {
	select {
	case n.acks <- a:
	case <-ctx.Done():
	}
}

// goodbye lets the others choose a new leader at once when this one is closed.
func (n *Node) goodbye() {
	g := n.opt.Group
	ctx, cancel := context.WithTimeout(context.Background(), n.quiet()/2)
	defer cancel()
	var wg sync.WaitGroup
	for _, p := range n.lead.peers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			g.Call(ctx, p.id, &Message{Kind: Goodbye, From: g.Self, Term: n.Term, Instance: n.G.Instance, UTCms: n.opt.Clock()})
		}()
	}
	wg.Wait()
}
