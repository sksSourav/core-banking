package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"corebank/internal/api"
	"corebank/internal/audit"
	"corebank/internal/client"
	"corebank/internal/copies"
	. "corebank/internal/format"
	"corebank/internal/ledger"
	"corebank/internal/logs"
	"corebank/internal/node"
	"corebank/internal/store"
)

const servers = 5

// group is five servers in one test, with a network that can fail in every way.
type group struct {
	t     *testing.T
	dir   string
	g     *Genesis
	i     [2]ed25519.PrivateKey
	opt   node.Options
	drop  atomic.Int64 // messages lost, out of 1000
	delay atomic.Int64 // longest delay in microseconds
	ahead [servers + 1]atomic.Int64

	mu    sync.RWMutex
	hosts [servers + 1]*copies.Host
	cut   [servers + 1][servers + 1]bool
	disks [servers + 1]*powerDisk
}

// powerDisk remembers what was synced. A power cut loses the rest.
type powerDisk struct {
	mu    sync.Mutex
	files map[string]*[2]int64 // written and synced length
}

type diskFile struct {
	*os.File
	d *powerDisk
	n *[2]int64
}

func (d *powerDisk) wrap(f store.File) store.File {
	x := f.(*os.File)
	at, _ := x.Seek(0, io.SeekCurrent)
	d.mu.Lock()
	defer d.mu.Unlock()
	n := &[2]int64{at, at}
	d.files[x.Name()] = n
	return &diskFile{x, d, n}
}

func (f *diskFile) Write(b []byte) (int, error) {
	n, err := f.File.Write(b)
	f.d.mu.Lock()
	f.n[0] += int64(n)
	f.d.mu.Unlock()
	return n, err
}

func (f *diskFile) Sync() error {
	f.d.mu.Lock()
	f.n[1] = f.n[0]
	f.d.mu.Unlock()
	return nil // the real sync would only make the test slower
}

func newGroup(t *testing.T) *group {
	g := &group{t: t, dir: t.TempDir()}
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for id := 1; id <= servers; id++ {
			b, _ := os.ReadFile(filepath.Join(node.LogsDir(copies.Folder(g.dir, id)), "database.log"))
			for _, l := range strings.Split(string(b), "\n") {
				if strings.Contains(l, "critical") || strings.Contains(l, "error") {
					t.Log(id, l)
				}
			}
		}
	})
	var err error
	if g.g, err = node.Init(g.dir, "TST", node.DefaultFees(), 1_000_000*Micros, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	for i := range g.i {
		g.i[i], _ = node.LoadKey(node.KeyPath(g.dir, []string{"issuer1", "issuer2"}[i]))
	}
	var addrs []string
	for range servers {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		addrs = append(addrs, ln.Addr().String())
	}
	if err := copies.Create(g.dir, g.g, addrs); err != nil {
		t.Fatal(err)
	}
	g.opt = node.Options{CheckpointEvery: 100 * time.Millisecond, SnapshotEvery: 250 * time.Millisecond, SegmentSize: 300_000}
	return g
}

func (g *group) start(id int) {
	g.t.Helper()
	o, d := g.opt, &powerDisk{files: map[string]*[2]int64{}}
	o.WrapFile = d.wrap
	o.Clock = func() int64 { return time.Now().UnixMilli() + g.ahead[id].Load() }
	o.Log, _ = logs.Open(node.LogsDir(copies.Folder(g.dir, id)), "database", "test")
	o.Group = &node.Group{Quiet: 150 * time.Millisecond, Call: func(ctx context.Context, to int, m *node.Message) (*node.Message, error) {
		return g.call(ctx, id, to, m)
	}}
	h, err := copies.Open(copies.Folder(g.dir, id), o)
	if err != nil {
		g.t.Fatal(id, err)
	}
	g.t.Cleanup(func() { // Windows deletes no folder with open files
		h.Kill()
		o.Log.Close()
	})
	g.mu.Lock()
	g.hosts[id], g.disks[id] = h, d
	g.mu.Unlock()
}

// call is the network. A lost question is never seen; after a lost answer the
// other side has acted, but nobody hears of it. Some messages arrive twice.
func (g *group) call(ctx context.Context, from, to int, m *node.Message) (*node.Message, error) {
	lost := func() bool {
		if d := g.delay.Load(); d > 0 {
			time.Sleep(time.Duration(mrand.Int64N(d)) * time.Microsecond)
		}
		g.mu.RLock()
		defer g.mu.RUnlock()
		return g.cut[from][to] || mrand.Int64N(1000) < g.drop.Load()
	}
	fail := func() (*node.Message, error) {
		select { // silence, not an error
		case <-ctx.Done():
		case <-time.After(200 * time.Millisecond):
		}
		return nil, errors.New("lost")
	}
	if lost() {
		return fail()
	}
	g.mu.RLock()
	h := g.hosts[to]
	g.mu.RUnlock()
	if h == nil {
		return nil, errors.New("refused")
	}
	x := *m
	x.From = from
	if mrand.Int64N(1000) < g.drop.Load() {
		y := x
		go h.Node().Receive(ctx, &y)
	}
	r, err := h.Node().Receive(ctx, &x)
	if err != nil {
		return nil, err
	}
	if lost() {
		return fail()
	}
	return r, nil
}

// powerCut stops a server at once and loses everything that was not synced.
func (g *group) powerCut(id int) {
	g.mu.Lock()
	h, d := g.hosts[id], g.disks[id]
	g.hosts[id] = nil
	g.mu.Unlock()
	if h == nil {
		return
	}
	h.Kill()
	for path, n := range d.files {
		if st, err := os.Stat(path); err == nil && st.Size() > n[1] {
			os.Chmod(path, 0o600)
			os.Truncate(path, n[1]+mrand.Int64N(st.Size()-n[1]+1)) // part of it may have reached the disk
		}
	}
}

func (g *group) leader() *node.Node {
	g.mu.RLock()
	defer g.mu.RUnlock()
	var best *node.Node
	for _, h := range g.hosts {
		if h == nil {
			continue
		}
		if n := h.Node(); n.Status().Leading && (best == nil || n.Status().Term > best.Status().Term) {
			best = n
		}
	}
	return best
}

func (g *group) wait(what string, ok func() bool) {
	g.t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			g.t.Fatal("too long: ", what)
		}
	}
}

func again(err error) bool {
	return err == node.ErrNoLeader || err == node.ErrUnsure || err == node.ErrStopped || err == node.ErrBusy
}

// send asks one server after another until one answers.
func (g *group) send(o SignedOrder) (*Receipt, error) {
	for end := time.Now().Add(30 * time.Second); ; {
		g.mu.RLock()
		h := g.hosts[1+mrand.IntN(servers)]
		g.mu.RUnlock()
		if h != nil {
			if r, err := h.Node().Submit(context.Background(), &o); err == nil || !again(err) {
				return r, err
			}
		}
		if time.Now().After(end) {
			return nil, errors.New("no answer in 30 seconds")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (g *group) must(o SignedOrder) *Receipt {
	r, err := g.send(o)
	if err != nil {
		g.t.Error(err)
		return &Receipt{}
	}
	return r
}

func (g *group) base(op Op) Order {
	now := time.Now().UnixMilli()
	return Order{Op: op, Instance: g.g.Instance, Txn: NewID(now), ValidUntil: now + 300_000}
}

func (g *group) person(money int64) who {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	o := SignedOrder{Order: g.base(OpOpen)}
	o.PublicKey = node.Public(k)
	o.Sign(0, k)
	p := who{k, g.must(o).Account}
	if money > 0 {
		m := SignedOrder{Order: g.base(OpIssue)}
		m.Role, m.Safety, m.Payee, m.Amount, m.Code = RoleIssuers, Standard, p.no, money, CodeIssue
		m.Sign(0, g.i[0])
		m.Sign(1, g.i[1])
		g.must(m)
	}
	return p
}

func (g *group) pay(a, b who, amount int64) SignedOrder {
	o := SignedOrder{Order: g.base(OpPay)}
	o.Safety, o.Account, o.Payee, o.Amount, o.Code = Standard, a.no, b.no, amount, CodePayment
	o.Sign(0, a.key)
	return o
}

// same waits until all servers have everything, stops them, and compares every
// byte of their ledgers and checkpoints. It returns the audit of one of them.
func (g *group) same(receipts []Receipt) *audit.Report {
	g.t.Helper()
	g.wait("all copies complete", func() bool {
		n := g.leader()
		if n == nil {
			return false
		}
		for _, c := range n.Status().Copies {
			if !c.Seen || c.Behind > 0 {
				return false
			}
		}
		return true
	})
	for id := servers; id > 0; id-- { // the last ones cannot confirm any more
		g.hosts[id].Close()
	}
	var ledgers, points [][]byte
	for id := 1; id <= servers; id++ {
		dir := copies.Folder(g.dir, id)
		files, _ := filepath.Glob(filepath.Join(node.LogPath(dir), "*.ledger"))
		slices.Sort(files)
		var all []byte
		for _, f := range files {
			b, _ := os.ReadFile(f)
			all = append(all, b...)
		}
		cp, _ := os.ReadFile(node.CheckpointPath(dir))
		ledgers, points = append(ledgers, all), append(points, cp)
	}
	longest := func(all [][]byte) (n int) {
		for i := range all {
			if len(all[i]) > len(all[n]) {
				n = i
			}
		}
		return n
	}
	l, c := longest(ledgers), longest(points)
	short := 0
	for i := range ledgers {
		if !bytes.HasPrefix(ledgers[l], ledgers[i]) || !bytes.HasPrefix(points[c], points[i]) {
			g.t.Errorf("server %d has a different ledger or different checkpoints", i+1)
		}
		if len(ledgers[l])-len(ledgers[i]) > 1000 { // more than the closing batches
			short++
		}
	}
	if short > 0 {
		g.t.Errorf("%d servers do not have everything", short)
	}
	dir := copies.Folder(g.dir, l+1)
	f, _ := os.Open(node.CheckpointPath(dir))
	cps, _, err := node.ReadCheckpoints(f, Hash{})
	f.Close()
	if err != nil {
		g.t.Fatal(err)
	}
	rep, err := audit.Run(audit.Input{Log: node.LogPath(dir), Checkpoints: cps, Receipts: receipts, Now: time.Now().UnixMilli()})
	if err != nil || !rep.OK {
		g.t.Fatalf("%v %+v", err, rep)
	}
	return rep
}

// TestCopies lets people pay while everything breaks: messages get lost, come
// late or twice, servers are cut off from each other, and lose their power.
// Every receipt must hold, and nobody may ever read an old balance.
func TestCopies(t *testing.T) {
	g := newGroup(t)
	for id := 1; id <= servers; id++ {
		g.start(id)
	}
	shop := g.person(0)
	const workers = 24
	var mu sync.Mutex
	var receipts []Receipt
	var orders []SignedOrder
	var stop atomic.Bool
	var wg sync.WaitGroup
	for range workers {
		p := g.person(1000 * Micros)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for left := int64(1000 * Micros); !stop.Load(); {
				o := g.pay(p, shop, 1000)
				r, err := g.send(o)
				if err != nil {
					t.Error(err)
					return
				}
				left -= 1000
				mu.Lock()
				receipts, orders = append(receipts, *r), append(orders, o)
				mu.Unlock()
				g.mu.RLock()
				all := g.hosts
				g.mu.RUnlock()
				for id, h := range all { // whoever answers must know the last payment
					if h == nil {
						continue
					}
					var got int64
					if h.Node().View(func(c *ledger.Core) { a, _ := c.Account(p.no); got = a.Balance }) == nil && got != left {
						t.Errorf("server %d showed an old balance", id)
						return
					}
				}
			}
		}()
	}
	length := 25 * time.Second
	if testing.Short() {
		length = 5 * time.Second
	}
	leaders := map[uint64]bool{}
	cuts, outages := 0, 0
	for end := time.Now().Add(length); time.Now().Before(end) && !t.Failed(); {
		g.drop.Store(mrand.Int64N(60))
		g.delay.Store(mrand.Int64N(4000))
		victim := 1 + mrand.IntN(servers)
		if n := g.leader(); n != nil {
			leaders[n.Status().Term] = true
			if mrand.IntN(2) == 0 {
				victim = n.Status().Self
			}
		}
		other := 1 + mrand.IntN(servers)
		switch mrand.IntN(5) {
		case 0, 1: // two servers cannot reach the others; perhaps only in one direction
			cuts++
			oneWay := mrand.IntN(3) == 0
			g.mu.Lock()
			for i := 1; i <= servers; i++ {
				if i != victim && i != other {
					g.cut[victim][i], g.cut[other][i] = true, true
					g.cut[i][victim], g.cut[i][other] = !oneWay, !oneWay
				}
			}
			g.mu.Unlock()
		case 2: // all servers lose their power at the same moment
			outages++
			var all sync.WaitGroup
			for id := 1; id <= servers; id++ {
				all.Add(1)
				go func() { defer all.Done(); g.powerCut(id) }()
			}
			all.Wait()
		default:
			outages++
			g.powerCut(victim)
			g.powerCut(other)
		}
		time.Sleep(time.Duration(100+mrand.IntN(600)) * time.Millisecond)
		g.mu.Lock()
		g.cut = [servers + 1][servers + 1]bool{}
		g.mu.Unlock()
		for id := 1; id <= servers; id++ {
			if g.hosts[id] == nil {
				g.start(id)
			}
		}
		time.Sleep(time.Duration(mrand.IntN(700)) * time.Millisecond)
	}
	stop.Store(true)
	g.drop.Store(0)
	wg.Wait()
	if t.Failed() {
		return
	}
	for k := range workers { // everybody asks again
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := k; i < len(orders); i += workers {
				if r := g.must(orders[i]); r.Sig != receipts[i].Sig {
					t.Error("a repeated order got another receipt")
				}
			}
		}()
	}
	wg.Wait()
	rep := g.same(receipts)
	t.Logf("%d payments, %d leaders seen, %d cut networks, %d power cuts, %d batches, %d checkpoints",
		len(receipts), len(leaders), cuts, outages, rep.Batches, rep.Checkpoints)
	if len(receipts) < 200 {
		t.Error("too few payments went through")
	}
}

// A minority can neither confirm nor show anything; a majority goes on.
func TestMajority(t *testing.T) {
	g := newGroup(t)
	for id := 1; id <= 3; id++ {
		g.start(id)
	}
	a, b := g.person(100*Micros), g.person(0)
	g.must(g.pay(a, b, Micros)) // three of five are enough
	g.powerCut(1)
	g.wait("two servers stop", func() bool { return g.leader() == nil })
	for id := 2; id <= 3; id++ {
		o := g.pay(a, b, Micros)
		if _, err := g.hosts[id].Node().Submit(context.Background(), &o); err != node.ErrNoLeader {
			t.Error("two of five servers accepted a payment", err)
		}
	}
	g.start(4) // it was never there before and gets everything
	g.must(g.pay(a, b, Micros))
	g.start(1)
	g.start(5)

	// A server with a wrong clock cannot lead the others into the future.
	for id := 1; id <= servers; id++ {
		g.ahead[id].Store(0)
	}
	old := g.leader()
	g.wait("a leader", func() bool { old = g.leader(); return old != nil })
	bad := old.Status().Self
	g.ahead[bad].Store(3_600_000)
	// It may wrongly refuse orders for a moment, but then the others replace it.
	g.wait("another leader", func() bool { n := g.leader(); return n != nil && n.Status().Self != bad })
	r := g.must(g.pay(a, b, Micros))
	if r.UTCms > time.Now().UnixMilli()+1000 {
		t.Error("a payment got a time in the future")
	}
	g.ahead[bad].Store(0)
	g.same(nil)
}

// A damaged copy does not start. After "rebuild" it gets everything again.
func TestRebuild(t *testing.T) {
	g := newGroup(t)
	for id := 1; id <= servers; id++ {
		g.start(id)
	}
	a, b := g.person(100*Micros), g.person(0)
	for range 50 {
		g.must(g.pay(a, b, 1000))
	}
	time.Sleep(300 * time.Millisecond)
	g.hosts[2].Close()
	dir := copies.Folder(g.dir, 2)
	raw, _ := os.ReadFile(firstFile(dir))
	raw[len(raw)/3] ^= 1
	os.Chmod(firstFile(dir), 0o600)
	os.WriteFile(firstFile(dir), raw, 0o600)
	os.RemoveAll(filepath.Join(dir, "snapshots"))
	if h, err := copies.Open(dir, node.Options{Full: true}); err == nil {
		h.Close()
		t.Fatal("a damaged copy started")
	}
	if _, err := node.Rebuild(dir, 1); err != nil {
		t.Fatal(err)
	}
	ballot := func() string { b, _ := os.ReadFile(filepath.Join(dir, "vote.json")); return string(b) }
	if !strings.Contains(ballot(), "joining") {
		t.Error("an empty copy may vote")
	}
	g.start(2)
	g.wait("the copy may vote again", func() bool { return !strings.Contains(ballot(), "joining") })
	for range 20 {
		g.must(g.pay(a, b, 1000))
	}
	g.same(nil)
}

// A leader that calculates wrongly finds nobody who saves its batch.
func TestWrongLeader(t *testing.T) {
	g := newGroup(t)
	for id := 1; id <= servers; id++ {
		g.start(id)
	}
	a, b := g.person(100*Micros), g.person(0)
	g.must(g.pay(a, b, 1000))
	n := g.leader()
	st := n.Status()
	id := 1 + st.Self%servers
	// The forged batch is whole and has the right hashes, but a balance is wrong.
	victim := copies.Folder(g.dir, id)
	forged := t.TempDir()
	at := store.Cursor{}
	g.wait("the copy is complete", func() bool { return g.leader() == n && n.Status().Copies[id-1].Behind == 0 })
	g.hosts[id].Close()
	os.CopyFS(filepath.Join(forged, "ledger"), os.DirFS(node.LogPath(victim)))
	var last []byte
	l, _, err := store.Open(filepath.Join(forged, "ledger"), node.Shard, at, func(x *store.Batch) error {
		for i := range x.Records {
			if x.Records[i].Type == store.RecEntry {
				last = bytes.Clone(x.Records[i].Data[8:])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	head := l.Head()
	term := st.Term + 100
	l.Add(store.RecLeader, append([]byte{0, 0, 0, 0, 0, 0, byte(term >> 8), byte(term)}, 0, 0, 0, byte(st.Self)))
	l.AddEntry((*[EntrySize]byte)(last), 0)
	var data []byte
	l.Commit(time.Now().UnixMilli(), func(_ store.Cursor, d []byte, _ store.Cursor) { data = d })
	l.Close()
	g.start(id)
	x := g.hosts[id].Node()
	r, err := x.Receive(context.Background(), &node.Message{Kind: node.Save, From: st.Self, Term: term, Instance: g.g.Instance, UTCms: time.Now().UnixMilli(), At: head, Data: data})
	if err != nil || r.OK {
		t.Fatal("a wrong batch was saved", err)
	}
	<-x.Done()
	if x.Err() == nil {
		t.Error("the copy goes on after a wrong batch")
	}
}

// The real connection: people reach the leader through any server.
func TestLink(t *testing.T) {
	g := newGroup(t)
	var urls []string
	var hosts []*copies.Host
	for id := 1; id <= servers; id++ {
		h, err := copies.Open(copies.Folder(g.dir, id), node.Options{Group: &node.Group{Quiet: 300 * time.Millisecond}})
		if err != nil {
			t.Fatal(err)
		}
		s := &api.Server{N: h.Node, Forward: h.Forward()}
		outer, inner := s.Handlers()
		if err := h.Serve(inner); err != nil {
			t.Fatal(err)
		}
		web := httptest.NewServer(outer)
		t.Cleanup(web.Close)
		t.Cleanup(h.Close)
		urls, hosts = append(urls, web.URL), append(hosts, h)
	}
	var err error
	var all *client.Client
	g.wait("a leader", func() bool { all, err = client.Dial(strings.Join(urls, ",")); return err == nil })
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	for i, u := range urls { // every single server gives an answer
		c, err := client.Dial(u)
		if err != nil {
			t.Fatal(i, err)
		}
		o := SignedOrder{Order: g.base(OpOpen)}
		o.PublicKey = node.Public(k)
		o.Sign(0, k)
		r, err := c.Send(&o)
		if err != nil {
			t.Fatal(i, err)
		}
		if b, err := c.Balance(r.Account, k); err != nil || b.Position != 1 {
			t.Error(i, b, err)
		}
	}
	i, err := all.Info()
	if err != nil || len(i.Copies) != servers {
		t.Error(i.Copies, err)
	}
	for id, h := range hosts { // the leader goes; the client does not notice
		if h.Node().Status().Leading {
			h.Close()
			t.Log("server", id+1, "stopped")
			break
		}
	}
	o := SignedOrder{Order: g.base(OpOpen)}
	o.PublicKey = node.Public(k)
	o.Sign(0, k)
	begin := time.Now()
	if _, err := all.Send(&o); err != nil {
		t.Error(err)
	}
	t.Logf("a new leader answered after %v", time.Since(begin).Round(time.Millisecond))
}

// A server gives one vote per term, even after a crash, only to a server that
// has everything, and never while a leader works.
func TestVotes(t *testing.T) {
	g := newGroup(t)
	vote := func(id, from int, kind uint8, term uint64, at store.Cursor, last uint64) bool {
		r, err := g.hosts[id].Node().Receive(context.Background(), &node.Message{Kind: kind, From: from, Term: term,
			Instance: g.g.Instance, UTCms: time.Now().UnixMilli(), At: at, LastTerm: last})
		if err != nil {
			t.Fatal(err)
		}
		return r.OK
	}
	g.start(3) // alone, so nobody leads
	far := store.Cursor{Seq: 99}
	if vote(3, 2, node.Vote, 50, far, 9) {
		t.Error("a vote directly after the start; an old leader may still count on it")
	}
	time.Sleep(200 * time.Millisecond)
	if vote(3, 2, node.Vote, 50, store.Cursor{}, 0) {
		t.Error("a vote for a server with less history")
	}
	if !vote(3, 2, node.Vote, 50, far, 9) {
		t.Fatal("no vote")
	}
	if vote(3, 4, node.Vote, 50, far, 9) {
		t.Error("two votes in one term")
	}
	g.powerCut(3)
	g.start(3)
	time.Sleep(200 * time.Millisecond)
	if vote(3, 4, node.Vote, 50, far, 9) {
		t.Error("a second vote after a restart")
	}
	if !vote(3, 2, node.Vote, 50, far, 9) {
		t.Error("the same vote was not repeated")
	}
	g.powerCut(3)
	for id := 1; id <= servers; id++ {
		g.start(id)
	}
	g.person(0)
	time.Sleep(100 * time.Millisecond)
	lead := g.leader().Status()
	for id := 1; id <= servers; id++ {
		from := 1 + id%servers
		if vote(id, from, node.Vote, lead.Term+9, far, lead.Term) || vote(id, from, node.AskVote, lead.Term+9, far, lead.Term) {
			t.Error("a vote against a leader that works")
		}
	}
	g.same(nil)
}
