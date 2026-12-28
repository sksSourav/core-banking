//go:build js

// Command corebank-web runs five real servers of the core inside a web page.
// It is the same code as in the other programs. Only the disk and the network
// are pretended: the disk is memory, and messages go from one server to the
// other inside the page. See build.sh.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall/js"
	"time"

	"corebank/internal/audit"
	"corebank/internal/copies"
	. "corebank/internal/format"
	"corebank/internal/ledger"
	"corebank/internal/node"
)

const (
	servers  = 5
	dir      = "/bank"
	start    = 1000 * Micros
	maxPaid  = 20_000 // the ledgers are in the memory of the page
	maxWait  = 40
	keepLast = 30
)

type person struct {
	name string
	key  ed25519.PrivateKey
	no   AccountNo
}

// event is a payment that the page shows.
type event struct {
	N      int    `json:"n"`
	From   string `json:"from"`
	To     string `json:"to"`
	Amount string `json:"amount"`
	Ms     int64  `json:"ms"` // from the first try to the receipt
	Tries  int    `json:"tries"`
}

type bank struct {
	g      *Genesis
	people []*person

	mu       sync.Mutex
	hosts    [servers + 1]*copies.Host
	busy     [servers + 1]bool
	cut      [servers + 1]bool
	failed   [servers + 1]string
	receipts []Receipt
	last     []event
	paid     int
	waiting  int
	rate     int // payments per second
}

func now() int64 { return time.Now().UnixMilli() }

func open() (*bank, error) {
	b := &bank{rate: 4, last: []event{}}
	var err error
	if b.g, err = node.Init(dir, "TEST", node.DefaultFees(), 1_000_000*Micros, now()); err != nil {
		return nil, err
	}
	var addrs []string
	for i := range servers {
		addrs = append(addrs, fmt.Sprintf("server-%d:9100", i+1))
	}
	if err := copies.Create(dir, b.g, addrs); err != nil {
		return nil, err
	}
	for id := 1; id <= servers; id++ {
		if err := b.on(id); err != nil {
			return nil, err
		}
	}
	for _, name := range []string{"Anna", "Bakery", "Ravi", "Mia"} {
		p := &person{name: name}
		if _, p.key, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return nil, err
		}
		o := b.order(OpOpen)
		o.PublicKey = node.Public(p.key)
		o.Sign(0, p.key)
		r, _, err := b.send(o, time.Minute)
		if err != nil {
			return nil, err
		}
		p.no = r.Account
		m := b.order(OpIssue)
		m.Role, m.Safety, m.Payee, m.Amount, m.Code = RoleIssuers, Standard, p.no, start, CodeIssue
		for i, k := range []string{"issuer1", "issuer2"} {
			key, err := node.LoadKey(node.KeyPath(dir, k))
			if err != nil {
				return nil, err
			}
			m.Sign(i, key)
		}
		if _, _, err := b.send(m, time.Minute); err != nil {
			return nil, err
		}
		b.people = append(b.people, p)
	}
	go b.traffic()
	return b, nil
}

func (b *bank) order(op Op) SignedOrder {
	return SignedOrder{Order: Order{Op: op, Instance: b.g.Instance, Txn: NewID(now()), ValidUntil: now() + 9*60_000}}
}

func (b *bank) payment(from, to *person, amount int64) SignedOrder {
	o := b.order(OpPay)
	o.Safety, o.Account, o.Payee, o.Amount, o.Code = Standard, from.no, to.no, amount, CodePayment
	o.Sign(0, from.key)
	return o
}

// on starts a server. It reads its whole ledger again and checks every hash.
func (b *bank) on(id int) error {
	b.mu.Lock()
	if b.hosts[id] != nil || b.busy[id] {
		b.mu.Unlock()
		return nil
	}
	b.busy[id] = true
	b.mu.Unlock()
	h, err := copies.Open(copies.Folder(dir, id), node.Options{Full: true, SnapshotEvery: time.Hour,
		Group: &node.Group{Call: func(ctx context.Context, to int, m *node.Message) (*node.Message, error) {
			return b.call(ctx, id, to, m)
		}}})
	b.mu.Lock()
	defer b.mu.Unlock()
	b.busy[id], b.failed[id] = false, ""
	if err != nil {
		b.failed[id] = err.Error()
		return err
	}
	b.hosts[id] = h
	return nil
}

// off is a power cut: the server gets no time to finish anything.
func (b *bank) off(id int) {
	b.mu.Lock()
	h := b.hosts[id]
	b.hosts[id] = nil
	b.mu.Unlock()
	if h != nil {
		h.Kill()
	}
}

func (b *bank) host(id int) (h *copies.Host, cut bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.hosts[id], b.cut[id]
}

// call is the network between the servers.
func (b *bank) call(ctx context.Context, from, to int, m *node.Message) (*node.Message, error) {
	_, cut := b.host(from)
	h, cut2 := b.host(to)
	if cut || cut2 {
		select {
		case <-ctx.Done():
		case <-time.After(200 * time.Millisecond):
		}
		return nil, errors.New("no connection")
	}
	if h == nil {
		return nil, errors.New("the server is off")
	}
	x := *m
	x.From = from
	return h.Node().Receive(ctx, &x)
}

// send does what a phone does: the same signed order goes to one server after
// another until one of them gives a receipt.
func (b *bank) send(o SignedOrder, patience time.Duration) (r *Receipt, tries int, err error) {
	err = errors.New("no server answers")
	first := mrand.IntN(servers)
	for end := time.Now().Add(patience); time.Now().Before(end); time.Sleep(25 * time.Millisecond) {
		for i := range servers {
			h, cut := b.host(1 + (first+i)%servers)
			if h == nil || cut {
				continue
			}
			tries++
			if r, err = h.Node().Submit(context.Background(), &o); err == nil {
				return r, tries, nil
			}
			var e *ledger.Error
			if errors.As(err, &e) && e.Code != "no_leader" && e.Code != "unknown_outcome" && e.Code != "stopped" && e.Code != "busy" {
				return nil, tries, err
			}
		}
	}
	return nil, tries, err
}

func (b *bank) pay(from, to *person, amount int64) error {
	b.mu.Lock()
	b.waiting++
	b.mu.Unlock()
	begin := time.Now()
	r, tries, err := b.send(b.payment(from, to, amount), 8*time.Minute)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.waiting--
	if err != nil {
		return err
	}
	b.paid++
	b.receipts = append(b.receipts, *r)
	b.last = append(b.last, event{b.paid, from.name, to.name, Money(amount), time.Since(begin).Milliseconds(), tries})
	if len(b.last) > keepLast {
		b.last = slices.Clone(b.last[len(b.last)-keepLast:])
	}
	return nil
}

func (b *bank) traffic() {
	for {
		b.mu.Lock()
		rate, full := b.rate, b.waiting >= maxWait || b.paid >= maxPaid
		b.mu.Unlock()
		if rate == 0 || full {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		time.Sleep(time.Second / time.Duration(rate))
		i := mrand.IntN(len(b.people))
		j := (i + 1 + mrand.IntN(len(b.people)-1)) % len(b.people)
		go b.pay(b.people[i], b.people[j], (1+mrand.Int64N(900))*Micros/100)
	}
}

// leader is the server that leads and can reach a majority, or 0.
func (b *bank) leader() (id int, n *node.Node) {
	for i := 1; i <= servers; i++ {
		h, cut := b.host(i)
		if h == nil || cut {
			continue
		}
		if x := h.Node(); x.Status().Leading && (n == nil || x.Status().Term > n.Status().Term) {
			id, n = i, x
		}
	}
	return id, n
}

type serverState struct {
	On     bool   `json:"on"`
	Busy   bool   `json:"busy"`
	Cut    bool   `json:"cut"`
	Leads  bool   `json:"leads"`
	Saved  uint64 `json:"saved"` // confirmed batches
	Failed string `json:"failed,omitempty"`
}

type account struct {
	Name    string `json:"name"`
	No      string `json:"no"`
	Balance string `json:"balance"`
	cents   int64
}

type state struct {
	Servers  []serverState `json:"servers"`
	Leader   int           `json:"leader"`
	Accounts []account     `json:"accounts"`
	Total    string        `json:"total"` // of all accounts; always zero
	Paid     int           `json:"paid"`
	Waiting  int           `json:"waiting"`
	Rate     int           `json:"rate"`
	Full     bool          `json:"full"`
	Last     []event       `json:"last"`
}

func (b *bank) state() state {
	s := state{}
	lead, n := b.leader()
	s.Leader = lead
	for id := 1; id <= servers; id++ {
		h, cut := b.host(id)
		x := serverState{On: h != nil, Cut: cut, Leads: id == lead}
		if h != nil {
			x.Saved = h.Node().Status().Commit
			if err := h.Node().Err(); err != nil && !errors.Is(err, node.ErrReopen) {
				x.Failed = err.Error()
			}
		}
		s.Servers = append(s.Servers, x)
	}
	if n != nil {
		n.View(func(c *ledger.Core) {
			var sum int64
			for _, p := range b.people {
				a, _ := c.Account(p.no)
				s.Accounts = append(s.Accounts, account{Name: p.name, No: p.no.String(), Balance: Money(a.Balance)})
				sum += a.Balance
			}
			for _, no := range []AccountNo{b.g.IssuanceAccount, b.g.FeeAccount} {
				a, _ := c.Account(no)
				sum += a.Balance
			}
			s.Total = Money(sum)
		})
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := range s.Servers {
		s.Servers[i].Busy = b.busy[i+1]
		if b.failed[i+1] != "" {
			s.Servers[i].Failed = b.failed[i+1]
		}
	}
	s.Paid, s.Waiting, s.Rate, s.Full, s.Last = b.paid, b.waiting, b.rate, b.paid >= maxPaid, slices.Clone(b.last)
	return s
}

// cheat tries to break a rule and gives the answer of the core.
func (b *bank) cheat(how string) (string, error) {
	anna, ravi := b.people[0], b.people[2]
	const patience = 5 * time.Second
	switch how {
	case "more": // spend more than there is
		_, _, err := b.send(b.payment(anna, ravi, 1_000_000*Micros), patience)
		return answer(err), nil
	case "changed": // change the amount after signing
		o := b.payment(anna, ravi, Micros)
		o.Amount = 500 * Micros
		_, _, err := b.send(o, patience)
		return answer(err), nil
	case "stranger": // spend from an account of somebody else
		o := b.payment(anna, ravi, Micros)
		o.Sign(0, ravi.key)
		_, _, err := b.send(o, patience)
		return answer(err), nil
	case "twice": // the same payment ten times
		o := b.payment(anna, ravi, Micros)
		same := 0
		var first *Receipt
		for range 10 {
			r, _, err := b.send(o, patience)
			if err != nil {
				return answer(err), nil
			}
			if first == nil {
				first = r
			}
			if r.Sig == first.Sig {
				same++
			}
		}
		b.mu.Lock()
		b.paid++
		b.receipts = append(b.receipts, *first)
		b.mu.Unlock()
		return fmt.Sprintf("Sent 10 times. Got the same receipt %d times. Paid once.", same), nil
	}
	return "", errors.New("unknown")
}

func answer(err error) string {
	if err == nil {
		return "ACCEPTED. This must not happen; please tell us!"
	}
	return "Refused: " + err.Error()
}

// damage changes one bit in the middle of the ledger of a server that is off.
func (b *bank) damage(id int) error {
	if h, _ := b.host(id); h != nil {
		return errors.New("switch the server off first")
	}
	files, err := filepath.Glob(filepath.Join(node.LogPath(copies.Folder(dir, id)), "*"))
	if err != nil || len(files) == 0 {
		return errors.New("no ledger file")
	}
	raw, err := os.ReadFile(files[0])
	if err != nil {
		return err
	}
	f, err := os.OpenFile(files[0], os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteAt([]byte{raw[len(raw)/2] ^ 1}, int64(len(raw)/2))
	return err
}

// rebuild throws a damaged copy away and gets everything from the others.
func (b *bank) rebuild(id int) error {
	if h, _ := b.host(id); h != nil {
		return errors.New("switch the server off first")
	}
	aside, err := node.Rebuild(copies.Folder(dir, id), now())
	if err != nil {
		return err
	}
	os.RemoveAll(aside) // only here, to save the memory of the page
	return b.on(id)
}

type auditAnswer struct {
	Server   int      `json:"server"`
	OK       bool     `json:"ok"`
	Checks   []string `json:"checks"`
	Failed   []int    `json:"failed"`
	Entries  uint64   `json:"entries"`
	Receipts int      `json:"receipts"`
	Ms       int64    `json:"ms"`
	Findings []string `json:"findings"`
}

// audit runs the independent audit program on the ledger of the leader and gives
// it every receipt that the page has got.
func (b *bank) audit() (*auditAnswer, error) {
	id, n := b.leader()
	if n == nil {
		return nil, errors.New("no server leads now; switch at least three on")
	}
	b.mu.Lock()
	receipts := slices.Clone(b.receipts)
	b.mu.Unlock()
	t := time.Now()
	folder := copies.Folder(dir, id)
	f, err := os.Open(node.CheckpointPath(folder))
	if err != nil {
		return nil, err
	}
	checkpoints, _, err := node.ReadCheckpoints(f, Hash{})
	f.Close()
	if err != nil {
		return nil, err
	}
	r, err := audit.Run(audit.Input{Log: node.LogPath(folder), Checkpoints: checkpoints, Receipts: receipts, Now: now()})
	if err != nil {
		return nil, err
	}
	a := &auditAnswer{Failed: []int{}, Findings: []string{}, Server: id, OK: r.OK, Checks: audit.Checks[1:], Entries: r.Entries, Receipts: r.Receipts, Ms: time.Since(t).Milliseconds()}
	for c := range r.Failed {
		a.Failed = append(a.Failed, c)
	}
	for _, f := range r.Findings {
		a.Findings = append(a.Findings, f.Text)
	}
	return a, nil
}

// request is what the page asks.
type request struct {
	Do   string `json:"do"`
	ID   int    `json:"id"`
	Rate int    `json:"rate"`
	How  string `json:"how"`
}

func (b *bank) do(r request) (any, error) {
	if r.ID < 0 || r.ID > servers {
		return nil, errors.New("no such server")
	}
	switch r.Do {
	case "state":
		return b.state(), nil
	case "on":
		return nil, b.on(r.ID)
	case "off":
		b.off(r.ID)
		return nil, nil
	case "cut":
		b.mu.Lock()
		b.cut[r.ID] = !b.cut[r.ID]
		b.mu.Unlock()
		return nil, nil
	case "damage":
		return nil, b.damage(r.ID)
	case "rebuild":
		return nil, b.rebuild(r.ID)
	case "rate":
		b.mu.Lock()
		b.rate = min(max(r.Rate, 0), 20)
		b.mu.Unlock()
		return nil, nil
	case "cheat":
		return b.cheat(r.How)
	case "audit":
		return b.audit()
	}
	return nil, errors.New("unknown request")
}

func main() {
	b, err := open()
	if err != nil {
		js.Global().Call("corebankReady", err.Error())
		return
	}
	// corebankAsk(json, answer) calls answer(error, json).
	js.Global().Set("corebankAsk", js.FuncOf(func(_ js.Value, args []js.Value) any {
		text, reply := args[0].String(), args[1]
		go func() {
			var r request
			err := json.Unmarshal([]byte(text), &r)
			var v any
			if err == nil {
				v, err = b.do(r)
			}
			if err != nil {
				reply.Invoke(err.Error(), nil)
				return
			}
			out, _ := json.Marshal(v)
			reply.Invoke(nil, string(out))
		}()
		return nil
	}))
	js.Global().Call("corebankReady", nil)
	select {}
}
