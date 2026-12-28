// Package e2e tests the parts together, the way they run in real life.
package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"corebank/internal/api"
	"corebank/internal/audit"
	"corebank/internal/client"
	"corebank/internal/fees"
	. "corebank/internal/format"
	"corebank/internal/ledger"
	"corebank/internal/logs"
	"corebank/internal/node"
	"corebank/internal/store"
)

type world struct {
	t     *testing.T
	dir   string
	clock atomic.Int64
	n     *node.Node
	g     *Genesis
	keys  map[string]ed25519.PrivateKey
	opt   node.Options
}

type who struct {
	key ed25519.PrivateKey
	no  AccountNo
}

func start(t *testing.T) *world {
	w := &world{t: t, dir: t.TempDir(), keys: map[string]ed25519.PrivateKey{}}
	w.clock.Store(1798329600000)
	g, err := node.Init(w.dir, "TST", node.DefaultFees(), 1_000_000*Micros, w.clock.Load())
	if err != nil {
		t.Fatal(err)
	}
	w.g = g
	for _, k := range node.KeyNames {
		if w.keys[k], err = node.LoadKey(node.KeyPath(w.dir, k)); err != nil {
			t.Fatal(err)
		}
	}
	w.opt = node.Options{Clock: w.clock.Load, CheckpointEvery: time.Hour}
	w.open()
	t.Cleanup(func() { w.n.Close() })
	return w
}

func (w *world) open() {
	n, err := node.Open(w.dir, w.opt)
	if err != nil {
		w.t.Fatal(err)
	}
	w.n = n
}

func (w *world) base(op Op) Order {
	return Order{Op: op, Instance: w.g.Instance, Txn: NewID(w.clock.Load()), ValidUntil: w.clock.Load() + 60_000}
}

func (w *world) must(o SignedOrder) *Receipt {
	w.t.Helper()
	r, err := w.n.Submit(context.Background(), &o)
	if err != nil {
		w.t.Fatal(err)
	}
	return r
}

func (w *world) person(zone uint32, money int64) who {
	w.t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	o := SignedOrder{Order: w.base(OpOpen)}
	o.Zone, o.PublicKey = zone, node.Public(k)
	o.Sign(0, k)
	p := who{k, w.must(o).Account}
	if money > 0 {
		w.must(w.issue(p, money))
	}
	return p
}

func (w *world) issue(p who, money int64) SignedOrder {
	o := SignedOrder{Order: w.base(OpIssue)}
	o.Role, o.Safety, o.Payee, o.Amount, o.Code = RoleIssuers, Standard, p.no, money, CodeIssue
	o.Sign(0, w.keys["issuer1"])
	o.Sign(1, w.keys["issuer2"])
	return o
}

func (w *world) pay(a, b who, amount int64) SignedOrder {
	o := SignedOrder{Order: w.base(OpPay)}
	o.Safety, o.Account, o.Payee, o.Amount, o.Code = Standard, a.no, b.no, amount, CodePayment
	o.Sign(0, a.key)
	return o
}

func (w *world) audit(dir string, change func(*audit.Input)) *audit.Report {
	w.t.Helper()
	in := audit.Input{Log: node.LogPath(dir), Now: w.clock.Load()}
	if f, err := os.Open(node.CheckpointPath(dir)); err == nil {
		if in.Checkpoints, _, err = node.ReadCheckpoints(f, Hash{}); err != nil {
			w.t.Fatal(err)
		}
		f.Close()
	}
	if change != nil {
		change(&in)
	}
	r, err := audit.Run(in)
	if err != nil {
		w.t.Fatal(err)
	}
	return r
}

func TestSignatures(t *testing.T) {
	w := start(t)
	a, b := w.person(0, 100*Micros), w.person(1, 0)
	refuse := func(name string, o SignedOrder) {
		t.Helper()
		if _, err := w.n.Submit(context.Background(), &o); err != node.ErrSignature {
			t.Errorf("%s: %v", name, err)
		}
	}
	o := w.pay(a, b, Micros)
	o.Amount++
	refuse("amount changed after signing", o)
	o = w.pay(a, b, Micros)
	o.Sign(0, b.key)
	refuse("signed by the receiver", o)
	o.Sigs[0] = Sig{}
	refuse("not signed", o)
	i := w.issue(a, Micros)
	i.Sigs[1] = i.Sigs[0]
	refuse("one issuer signs twice", i)
	i.Sign(1, w.keys["operator"])
	refuse("operator signs for an issuer", i)

	p := w.pay(a, b, 10*Micros)
	w.must(p)
	c := SignedOrder{Order: w.base(OpPay)}
	c.Safety, c.Account, c.Payee, c.Amount, c.Code, c.Related = Standard, b.no, a.no, Micros, CodeCorrection, p.Txn
	c.Sign(0, w.keys["operator"])
	refuse("operator takes money back", c)
	c.Sign(0, a.key)
	refuse("payer takes money back", c)
	c.Role = RoleCourt
	c.Sign(0, w.keys["court"])
	w.must(c)
	x := w.pay(b, a, Micros)
	x.Role = RoleCourt
	x.Sign(0, w.keys["court"])
	refuse("court makes an ordinary payment", x)

	m := SignedOrder{Order: w.base(OpMark)}
	m.Role, m.Safety, m.Account, m.Code, m.Narration = RoleCustomers, Standard, a.no, CodeLinked, Hash{1}
	m.Sign(0, a.key)
	refuse("a person writes a mark", m)
	m.Sign(0, w.keys["operator"])
	refuse("the operator writes a mark", m)
	m.Sign(0, w.keys["customers"])
	marked := w.must(m)
	w.n.Close() // a mark survives a restart and can be asked for again
	w.open()
	if again := w.must(m); again.Sig != marked.Sig {
		t.Error("the same mark was written twice")
	}
	x = w.pay(a, b, Micros)
	x.Sign(0, w.keys["customers"])
	refuse("the customer layer makes a payment", x)
	x.Role = RoleCustomers
	x.Sign(0, w.keys["customers"])
	refuse("the customer layer makes a payment with its role", x)
	w.n.Close()
	if r := w.audit(w.dir, nil); !r.OK {
		t.Fatalf("%+v", r.Findings)
	}
}

// Many people pay at the same time, the server is dropped again and again
// without a clean stop, and nothing confirmed is ever lost.
func TestParallelAndRestart(t *testing.T) {
	w := start(t)
	people := make([]who, 20)
	for i := range people {
		people[i] = w.person(uint32(i%3), 1000*Micros)
	}
	var mu sync.Mutex
	var receipts []Receipt
	var orders []SignedOrder
	for round := range 4 {
		var wg sync.WaitGroup
		for i := range 50 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for k := range 20 {
					a, b := people[(i+k)%20], people[(i*3+k*7+1)%20]
					if a.no == b.no {
						continue
					}
					o := w.pay(a, b, Micros)
					r, err := w.n.Submit(context.Background(), &o)
					if err != nil {
						t.Error(err)
						return
					}
					mu.Lock()
					receipts, orders = append(receipts, *r), append(orders, o)
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		if round%2 == 0 {
			w.n.Kill()
		} else {
			w.n.Close()
		}
		w.clock.Add(1000)
		w.open()
	}
	for i := range orders { // a phone that lost its answer asks again
		r, err := w.n.Submit(context.Background(), &orders[i])
		if err != nil || r.Entries != receipts[i].Entries || r.Sig != receipts[i].Sig {
			t.Fatal("a repeated order got another answer", err)
		}
	}
	if err := w.n.View(func(c *ledger.Core) {
		if err := c.Check(); err != nil {
			t.Error(err)
		}
		if c.Money() != 20_000*Micros {
			t.Error("money was created or lost")
		}
	}); err != nil {
		t.Fatal(err)
	}
	w.n.Close()
	r := w.audit(w.dir, func(in *audit.Input) { in.Receipts = receipts })
	if !r.OK || r.Receipts < 3000 || r.Checkpoints == 0 {
		t.Fatalf("%+v", r)
	}
}

// Disk trouble: the payment is not confirmed, the server stops taking orders,
// and after a restart the ledger is correct.
func TestDiskFailure(t *testing.T) {
	w := start(t)
	a, b := w.person(0, 100*Micros), w.person(0, 0)
	w.n.Close()
	var broken atomic.Bool
	w.opt.WrapFile = func(f store.File) store.File { return &disk{f, &broken} }
	w.open()
	good := w.pay(a, b, Micros)
	w.must(good)
	broken.Store(true)
	lost := w.pay(a, b, Micros)
	if _, err := w.n.Submit(context.Background(), &lost); err != node.ErrDisk {
		t.Fatal("confirmed without a disk:", err)
	}
	broken.Store(false)
	if _, err := w.n.Submit(context.Background(), &good); err != node.ErrDisk {
		t.Fatal("the server went on after a disk error:", err)
	}
	w.n.Close()
	w.opt.WrapFile = nil
	w.open()
	w.must(lost) // sent again: done once, whatever had reached the disk
	w.n.View(func(c *ledger.Core) {
		if x, _ := c.Account(b.no); x.Balance != 2*Micros {
			t.Error("balance", x.Balance)
		}
	})
	w.n.Close()
	if r := w.audit(w.dir, nil); !r.OK {
		t.Fatalf("%+v", r.Findings)
	}
}

type disk struct {
	store.File
	broken *atomic.Bool
}

func (d *disk) Write(p []byte) (int, error) {
	if d.broken.Load() {
		n, _ := d.File.Write(p[:len(p)/2])
		return n, errors.New("i/o error")
	}
	return d.File.Write(p)
}

func TestFeesOverHTTP(t *testing.T) {
	w := start(t)
	a, b, c := w.person(0, 100*Micros), w.person(1, 100*Micros), w.person(2, 100*Micros)
	for range 5 {
		w.must(w.pay(a, b, Micros))
	}
	w.must(w.pay(b, c, Micros))
	logDir := t.TempDir()
	app, err := logs.Open(logDir, "application", "s1")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(people(&api.Server{N: func() *node.Node { return w.n }, Log: app}))
	defer srv.Close()
	cl, err := client.Dial(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	cl.Now = w.clock.Load
	day := DayOf(w.clock.Load())
	propose := func(slot int, change int64) api.FeeAnswer {
		t.Helper()
		_, list, err := fees.Calculate(node.LogPath(w.dir), day)
		if err != nil {
			t.Fatal(err)
		}
		for i := range list {
			list[i].Amount += change
			list[i].Sign(slot, w.keys[[]string{"fee1", "fee2"}[slot]])
		}
		x, err := cl.SendFees(list)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	propose(0, 0)
	if x := propose(1, 0); x.Refused != 3 {
		t.Fatal("fees were taken before the day ended", x)
	}
	w.clock.Store((day+1)*DayMs + 1)
	if x := propose(0, 0); x.Waiting != 3 {
		t.Fatal("one fee server was enough", x)
	}
	if x := propose(1, 1); x.Differs != 3 {
		t.Fatal("different results were not noticed", x)
	}
	if x := propose(1, 0); x.Posted != 3 {
		t.Fatal("equal results were not posted", x)
	}
	if x := propose(1, 0); x != (api.FeeAnswer{}) {
		t.Fatal("a day was charged twice", x)
	}
	// 5 x 42/2 for a; 5 x 42/2 + 100/2 for b; 100/2 for c, in the default table.
	for _, p := range []struct {
		who
		want int64
	}{{a, 95*Micros - 105}, {b, 104*Micros - 155}, {c, 101*Micros - 50}} {
		x, err := cl.Balance(p.no, p.key)
		if err != nil || x.Balance != p.want || x.Fees != 0 {
			t.Errorf("balance %d, want %d, %v", x.Balance, p.want, err)
		}
	}
	if _, err := cl.Balance(a.no, b.key); err == nil {
		t.Error("someone else could read the account")
	}
	w.n.Close()
	w.open()
	srv2 := httptest.NewServer(people(&api.Server{N: func() *node.Node { return w.n }}))
	defer srv2.Close()
	cl.URLs = []string{srv2.URL}
	lines, _, err := cl.History(b.no, b.key)
	if err != nil || len(lines) != 9 {
		t.Error("history", len(lines), err)
	}
	w.n.Close()
	if r := w.audit(w.dir, nil); !r.OK || r.FeesPosted != 310 {
		t.Fatalf("%+v", r)
	}
	app.Close()
	lr, err := logs.Scan(logDir)
	if err != nil || len(lr.Broken) > 0 {
		t.Fatalf("%+v %v", lr, err)
	}
	b2, _ := os.ReadFile(filepath.Join(logDir, "application.log"))
	if !bytes.Contains(b2, []byte("A3011")) || bytes.Contains(b2, []byte(a.no.String())) {
		t.Error("the application log is wrong")
	}
}

func TestBadRequests(t *testing.T) {
	w := start(t)
	h := people(&api.Server{N: func() *node.Node { return w.n }})
	for _, body := range []string{"", "{", "[]", `{"op":300}`, `{"op":2,"x":1}`, `{"account":"123"}`, `{"txn":"zz"}`, `{"op":2}`, strings.Repeat("a", 1<<16)} {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest("POST", "/v1/orders", strings.NewReader(body)))
		if r.Code < 400 || r.Code >= 500 {
			t.Errorf("%.20q gave %d", body, r.Code)
		}
	}
	r := httptest.NewRecorder()
	h.ServeHTTP(r, httptest.NewRequest("POST", "/demo/grant", strings.NewReader("{}")))
	if r.Code != http.StatusNotFound {
		t.Error("test money is available outside demonstration mode")
	}
}

type finder struct {
	*store.Log
	ids map[ID]int64
}

func (f *finder) Find(ID) (int64, bool)         { return 0, false }
func (f *finder) Entry(loc int64) (Entry, bool) { return f.OwnEntry(loc) }

// forge writes a log the way a dishonest operator could: every hash is right,
// because the operator can calculate hashes too.
func (w *world) forge(change func(seq uint64, s *SignedOrder) (keep bool), extra func(*ledger.Core, *store.Log, int64)) string {
	w.t.Helper()
	dir := w.t.TempDir()
	var c *ledger.Core
	h := &finder{ids: map[ID]int64{}}
	l, _, err := store.Open(node.LogPath(dir), node.Shard, store.Cursor{}, func(*store.Batch) error { return nil })
	if err != nil {
		w.t.Fatal(err)
	}
	defer l.Close()
	h.Log = l
	var g Genesis
	var now int64
	_, err = store.Read(node.LogPath(w.dir), store.Cursor{}, func(b *store.Batch) error {
		now = b.UTCms
		for i, r := range b.Records {
			switch r.Type {
			case store.RecGenesis:
				if err := json.Unmarshal(r.Data, &g); err != nil {
					return err
				}
				c, _ = ledger.New(g, h)
				l.Add(r.Type, r.Data)
			case store.RecOrder, store.RecPay:
				s, err := b.Order(i, g.Instance)
				if err != nil {
					return err
				}
				if change != nil && !change(b.Seq, &s) {
					continue
				}
				es, err := c.Apply(&s.Order, s.Digest(), now)
				if err != nil {
					return err
				}
				node.Record(c, l, &s, es)
			}
		}
		return l.Commit(now, nil)
	})
	if err != nil {
		w.t.Fatal(err)
	}
	if extra != nil {
		extra(c, l, now)
		if err := l.Commit(now, nil); err != nil {
			w.t.Fatal(err)
		}
	}
	return dir
}

func TestDishonestOperator(t *testing.T) {
	w := start(t)
	a, b := w.person(0, 100*Micros), w.person(1, 100*Micros)
	target := w.pay(a, b, 10*Micros)
	receipt := w.must(target)
	w.must(w.pay(b, a, Micros))
	day := DayOf(w.clock.Load())
	w.n.Close()
	witnessed := w.audit(w.dir, nil)
	if !witnessed.OK || witnessed.Checkpoints == 0 {
		t.Fatalf("%+v", witnessed.Findings)
	}
	f, _ := os.Open(node.CheckpointPath(w.dir))
	seen, _, _ := node.ReadCheckpoints(f, Hash{})
	f.Close()

	expect := func(name, dir string, check int, change func(*audit.Input)) {
		t.Helper()
		r := w.audit(dir, change)
		if r.OK || r.Failed[check] == 0 {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if r := w.audit(w.forge(nil, nil), nil); !r.OK {
		t.Fatalf("an honest copy was refused: %+v", r.Findings)
	}
	expect("a larger payment", w.forge(func(_ uint64, s *SignedOrder) bool {
		if s.Txn == target.Txn {
			s.Amount *= 2
		}
		return true
	}, nil), 6, nil)

	without := w.forge(func(_ uint64, s *SignedOrder) bool { return s.Txn != target.Txn }, nil)
	if r := w.audit(without, nil); !r.OK {
		t.Fatal("a payment left out cannot be seen in the log alone; this test expects that")
	}
	expect("a payment left out, receipt", without, 8, func(in *audit.Input) { in.Receipts = []Receipt{*receipt} })
	expect("a payment left out, witness", without, 7, func(in *audit.Input) { in.Witnessed = seen })

	forgeOrder := func(o SignedOrder) func(*ledger.Core, *store.Log, int64) {
		return func(c *ledger.Core, l *store.Log, now int64) {
			es, err := c.Apply(&o.Order, o.Digest(), now)
			if err != nil {
				t.Fatal(err)
			}
			node.Record(c, l, &o, es)
		}
	}
	secret := w.issue(a, 5*Micros)
	secret.Sign(1, w.keys["operator"])
	expect("secret money", w.forge(nil, forgeOrder(secret)), 6, nil)
	steal := w.pay(a, b, Micros)
	steal.Sign(0, w.keys["operator"])
	expect("an unsigned payment", w.forge(nil, forgeOrder(steal)), 6, nil)
	mark := SignedOrder{Order: w.base(OpMark)}
	mark.Role, mark.Safety, mark.Account, mark.Code, mark.Narration = RoleCustomers, Standard, a.no, CodeLinked, Hash{1}
	mark.Sign(0, w.keys["operator"])
	expect("a mark that the customer layer did not send", w.forge(nil, forgeOrder(mark)), 6, nil)

	expect("an entry nobody asked for", w.forge(nil, func(c *ledger.Core, l *store.Log, now int64) {
		x, _ := c.Account(b.no)
		e := Entry{Txn: ID{1}, Account: b.no, Corresponding: a.no, Position: x.Position + 1, UTCms: now, Amount: 5,
			BalanceAfter: x.Balance + 5, Code: 1000, FeeTable: 1, Direction: Credit, Safety: 1, Previous: x.Last}
		var buf [EntrySize]byte
		e.Encode(&buf)
		l.AddEntry(&buf, x.Loc)
	}), 4, nil)

	// Both fee servers agree on a fee that is too high but within the reserve.
	w.clock.Store((day+1)*DayMs + 1)
	_, list, err := fees.Calculate(node.LogPath(w.dir), day)
	if err != nil || len(list) != 2 {
		t.Fatal(len(list), err)
	}
	w.open()
	list[0].Amount++
	list[0].Sign(0, w.keys["fee1"])
	list[0].Sign(1, w.keys["fee2"])
	w.must(list[0])
	w.n.Close()
	expect("a fee that is too high", w.dir, 5, nil)
}

// The server itself refuses to start on a changed or shortened history.
func TestServerRefusesChangedHistory(t *testing.T) {
	w := start(t)
	a, b := w.person(0, 100*Micros), w.person(1, 0)
	for range 5 {
		w.must(w.pay(a, b, Micros))
	}
	w.n.Close()
	good, _ := os.ReadFile(firstFile(w.dir))
	try := func(name string, b []byte) {
		t.Helper()
		os.WriteFile(firstFile(w.dir), b, 0o600)
		if n, err := node.Open(w.dir, w.opt); err == nil {
			n.Close()
			t.Error(name, "was accepted")
		}
	}
	changed := bytes.Clone(good)
	changed[len(good)/2] ^= 1
	try("changed byte", changed)
	try("shorter history", good[:len(good)-1000])
	last := bytes.Clone(good)
	last[len(good)-100] ^= 1
	try("changed last batch", last)
	forged, _ := os.ReadFile(firstFile(w.forge(func(seq uint64, s *SignedOrder) bool { return s.Op != OpPay }, nil)))
	try("history without payments", forged)
	os.WriteFile(firstFile(w.dir), good, 0o600)
	w.open()
}

func people(s *api.Server) http.Handler {
	outer, _ := s.Handlers()
	return outer
}

func firstFile(dir string) string {
	all, _ := filepath.Glob(filepath.Join(node.LogPath(dir), "*.ledger"))
	return all[0]
}

func TestLock(t *testing.T) {
	w := start(t)
	if n, err := node.Open(w.dir, w.opt); err == nil {
		n.Close()
		t.Fatal("two servers opened one data folder")
	}
}
