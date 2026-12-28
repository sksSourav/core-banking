package customers

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"math/rand/v2"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"corebank/internal/audit"
	"corebank/internal/client"
	. "corebank/internal/format"
	"corebank/internal/ledger"
	"corebank/internal/node"
)

// world is a core and a customer layer. Between them, answers can get lost.
type world struct {
	t     *testing.T
	core  string
	dir   string
	n     *node.Node
	s     *Service
	court ed25519.PrivateKey
	key   ed25519.PrivateKey
	clock atomic.Int64
	bad   atomic.Int64 // out of 100: the core gets the order, but its answer is lost
	off   atomic.Bool  // the core does not get anything
	late  atomic.Bool  // the core does not get the marks
}

func (w *world) Send(o *SignedOrder) (*Receipt, error) {
	if w.off.Load() || o.Op == OpMark && w.late.Load() || rand.Int64N(100) < w.bad.Load()/2 {
		return nil, errors.New("no connection")
	}
	r, err := w.n.Submit(context.Background(), o)
	if rand.Int64N(100) < w.bad.Load() {
		return nil, errors.New("no answer")
	}
	var e *ledger.Error
	if errors.As(err, &e) {
		return nil, &client.Refused{Code: e.Code, Text: e.Text}
	}
	return r, err
}

func start(t *testing.T) *world {
	w := &world{t: t, core: t.TempDir(), dir: t.TempDir()}
	w.clock.Store(1798329600000)
	if _, err := node.Init(w.core, "TST", node.DefaultFees(), 1_000_000*Micros, w.clock.Load()); err != nil {
		t.Fatal(err)
	}
	var err error
	if w.n, err = node.Open(w.core, node.Options{Clock: w.clock.Load}); err != nil {
		t.Fatal(err)
	}
	w.key, _ = node.LoadKey(node.KeyPath(w.core, "customers"))
	w.court, _ = node.LoadKey(node.KeyPath(w.core, "court"))
	w.open()
	t.Cleanup(func() { w.s.Close(); w.n.Close() })
	return w
}

func (w *world) open() {
	s, err := Open(w.dir, w.n.G, w.key, w, nil)
	if err != nil {
		w.t.Fatal(err)
	}
	s.sending.Lock()
	s.Clock = w.clock.Load
	s.sending.Unlock()
	w.s = s
}

type who struct {
	key ed25519.PrivateKey
	id  ID
}

func (w *world) ask(key ed25519.PrivateKey, r Request) (*Answer, error) {
	if r.No.IsZero() {
		r.No = NewID(w.clock.Load())
	}
	q, err := Sign(w.n.G.Instance, &r, key)
	if err != nil {
		w.t.Fatal(err)
	}
	return w.s.Do(&q)
}

func (w *world) must(key ed25519.PrivateKey, r Request) *Answer {
	w.t.Helper()
	a, err := w.ask(key, r)
	if err != nil {
		w.t.Fatal(r.Action, err)
	}
	return a
}

func (w *world) refuse(want *Error, key ed25519.PrivateKey, r Request) {
	w.t.Helper()
	if _, err := w.ask(key, r); err != want {
		w.t.Errorf("%s: got %v, want %v", r.Action, err, want)
	}
}

func (w *world) person(name string) who {
	w.t.Helper()
	_, k, _ := ed25519.GenerateKey(nil)
	return who{k, w.must(k, Request{Action: "register", Profile: &Profile{Name: name, Contact: name + "@example.org"}}).Customer}
}

func (w *world) opening(customer ID) (Request, ed25519.PrivateKey) {
	_, k, _ := ed25519.GenerateKey(nil)
	now := w.clock.Load()
	o := &SignedOrder{Order: Order{Op: OpOpen, Instance: w.n.G.Instance, Txn: NewID(now), ValidUntil: now + 540_000, PublicKey: node.Public(k)}}
	o.Sign(0, k)
	return Request{No: NewID(now), Action: "open", Customer: customer, Order: o,
		OrderSig: Sig(ed25519.Sign(k, OwnerProof(o.Instance, customer, o.Txn)))}, k
}

func (w *world) account(p who, customer ID) AccountNo {
	w.t.Helper()
	r, _ := w.opening(customer)
	return w.must(p.key, r).Account
}

func (w *world) sent() {
	w.t.Helper()
	for range 2000 {
		if n, err := w.s.Waiting(); err != nil {
			w.t.Fatal(err)
		} else if n == 0 {
			return
		}
		w.s.poke()
		time.Sleep(5 * time.Millisecond)
	}
	w.t.Fatal("orders still wait")
}

func (w *world) audit() *Report {
	w.t.Helper()
	r, err := Audit(w.dir, node.LogPath(w.core))
	if err != nil {
		w.t.Fatal(err)
	}
	return r
}

func TestOwners(t *testing.T) {
	w := start(t)
	anna, ravi, mia := w.person("Anna"), w.person("Ravi"), w.person("Mia")
	a := w.account(anna, anna.id)
	w.refuse(ErrKnown, anna.key, Request{Action: "register", Profile: &Profile{Name: "Anna again"}})
	_, stranger, _ := ed25519.GenerateKey(nil)
	w.refuse(ErrPerson, stranger, Request{Action: "show"})
	w.refuse(ErrRights, ravi.key, Request{Action: "show", Customer: anna.id})

	// A couple: Ravi joins, and the account stays the same.
	couple := w.must(anna.key, Request{Action: "create", Kind: "group", Profile: &Profile{Name: "Anna and Ravi"}}).Customer
	joint := w.account(anna, couple)
	w.refuse(ErrInvite, ravi.key, Request{Action: "accept", Customer: couple})
	w.refuse(ErrRights, ravi.key, Request{Action: "invite", Customer: couple, Person: ravi.id})
	w.must(anna.key, Request{Action: "invite", Customer: couple, Person: ravi.id})
	if v := w.must(ravi.key, Request{Action: "show"}).View; len(v.Invitations) != 1 || v.Profile.Name != "Ravi" || len(v.Accounts) != 0 {
		t.Errorf("%+v", v)
	}
	w.refuse(ErrInvite, mia.key, Request{Action: "accept", Customer: couple})
	w.must(ravi.key, Request{Action: "accept", Customer: couple})
	w.refuse(ErrInvite, ravi.key, Request{Action: "accept", Customer: couple})
	v := w.must(ravi.key, Request{Action: "show", Customer: couple}).View
	if len(v.Actors) != 2 || len(v.Accounts) != 1 || v.Accounts[0] != joint || v.Profile.Name != "Anna and Ravi" {
		t.Errorf("%+v", v)
	}
	w.refuse(ErrRights, ravi.key, Request{Action: "remove", Customer: couple, Person: anna.id})
	w.must(anna.key, Request{Action: "leave", Customer: couple})
	w.refuse(ErrLast, ravi.key, Request{Action: "leave", Customer: couple})
	w.refuse(ErrRights, anna.key, Request{Action: "show", Customer: couple})

	// An invitation from somebody who may no longer act is worth nothing.
	w.must(ravi.key, Request{Action: "invite", Customer: couple, Person: anna.id})
	w.must(anna.key, Request{Action: "accept", Customer: couple})
	w.must(anna.key, Request{Action: "invite", Customer: couple, Person: mia.id})
	w.must(anna.key, Request{Action: "leave", Customer: couple})
	w.refuse(ErrInvite, mia.key, Request{Action: "accept", Customer: couple})

	// A bakery chooses its people.
	bakery := w.must(mia.key, Request{Action: "create", Kind: "organisation", Profile: &Profile{Name: "Bakery"}}).Customer
	w.must(mia.key, Request{Action: "invite", Customer: bakery, Person: anna.id})
	w.must(anna.key, Request{Action: "accept", Customer: bakery})
	w.must(mia.key, Request{Action: "remove", Customer: bakery, Person: anna.id})
	w.refuse(ErrRights, anna.key, Request{Action: "show", Customer: bakery})

	// A river: only a court chooses another guardian.
	river := w.must(mia.key, Request{Action: "create", Kind: "protected", Profile: &Profile{Name: "The river"}}).Customer
	w.account(mia, river)
	w.refuse(ErrGuardian, mia.key, Request{Action: "leave", Customer: river})
	w.refuse(ErrGuardian, mia.key, Request{Action: "invite", Customer: river, Person: ravi.id})
	w.refuse(ErrSignature, mia.key, Request{Action: "court", Customer: river, Person: ravi.id})
	w.must(w.court, Request{Action: "court", Customer: river, Person: ravi.id})
	w.refuse(ErrRights, mia.key, Request{Action: "show", Customer: river})
	w.must(ravi.key, Request{Action: "show", Customer: river})

	// Nobody can take an order that was signed for somebody else's account.
	r, _ := w.opening(anna.id)
	r.Customer = mia.id
	w.refuse(ErrOrder, mia.key, r)
	r, _ = w.opening(anna.id)
	w.refuse(ErrRights, mia.key, r)

	w.sent()
	rep := w.audit()
	// 3 links, 4 changes of the couple, 1 new guardian; the bakery has no account.
	if !rep.OK || rep.Lines != 8 || rep.Accounts != 3 || rep.Unlinked != 0 {
		t.Errorf("%+v", rep)
	}
	w.n.View(func(c *ledger.Core) {
		if x, _ := c.Account(a); x.Position != 2 { // opened, linked
			t.Error("the account has", x.Position, "lines")
		}
	})
}

func TestRepeat(t *testing.T) {
	w := start(t)
	_, k, _ := ed25519.GenerateKey(nil)
	r := Request{No: NewID(w.clock.Load()), Action: "register", Profile: &Profile{Name: "Anna"}}
	id := w.must(k, r).Customer
	if again := w.must(k, r).Customer; again != id {
		t.Error("the same request made a second person")
	}
	r.Profile = &Profile{Name: "Other"}
	w.refuse(ErrReused, k, r)
	open, _ := w.opening(id)
	first := w.must(k, open)
	if second := w.must(k, open); second.Account != first.Account || second.Receipt.Sig != first.Receipt.Sig {
		t.Error("the same request opened a second account")
	}
	w.clock.Add(NumberPastMs + 1)
	w.refuse(ErrNumber, k, open)
	q, _ := Sign(ID{1}, &Request{No: NewID(w.clock.Load()), Action: "show"}, k)
	if _, err := w.s.Do(&q); err != ErrSignature {
		t.Error("a request for another system was accepted")
	}
}

// Everything breaks at every place: answers are lost, the core is away for
// longer than an order is valid, and the layer stops and starts again. In the
// end every account has one customer, and every line has exactly one mark.
func TestBadConnection(t *testing.T) {
	w := start(t)
	people := make([]who, 6)
	for i := range people {
		people[i] = w.person("Person")
	}
	w.bad.Store(40)
	opened := map[AccountNo]ID{}
	for round := range 15 {
		w.late.Store(round%5 == 1)
		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, p := range people {
			r, _ := w.opening(p.id)
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range 200 {
					a, err := w.ask(p.key, r)
					if err == nil {
						mu.Lock()
						opened[a.Account] = p.id
						mu.Unlock()
						return
					}
					if err != ErrWaiting {
						t.Error(err)
						return
					}
				}
				t.Error("no answer after 200 tries")
			}()
		}
		wg.Wait()
		if w.late.Load() { // the orders for these marks grow too old
			if n, _ := w.s.Waiting(); n < len(people) {
				t.Error("only", n, "marks wait")
			}
			w.clock.Add(NumberPastMs + 60_000)
		}
		if round%3 == 0 {
			w.s.Close()
			w.open()
		}
	}
	w.bad.Store(0)
	w.sent()
	rep := w.audit()
	if !rep.OK || rep.Accounts != len(opened) || rep.Lines != len(opened) || rep.Unlinked != 0 || rep.Waiting != 0 {
		t.Errorf("%d opened, %+v", len(opened), rep)
	}
	for _, p := range people {
		for _, no := range w.must(p.key, Request{Action: "show"}).View.Accounts {
			if opened[no] != p.id {
				t.Error("an account belongs to the wrong person")
			}
			delete(opened, no)
		}
	}
	if len(opened) != 0 {
		t.Error("accounts without their owner:", len(opened))
	}
	w.n.Close()
	x, err := audit.Run(audit.Input{Log: node.LogPath(w.core), Now: w.clock.Load()})
	if err != nil || !x.OK || x.Codes[CodeLinked] != rep.Lines {
		t.Errorf("%v %+v", err, x)
	}
}

// After forgetting, the name is in no file any more, and the ledgers still agree.
func TestForget(t *testing.T) {
	w := start(t)
	_, k, _ := ed25519.GenerateKey(nil)
	register := Request{No: NewID(w.clock.Load()), Action: "register", Profile: &Profile{Name: "Anna-Kowalska"}}
	anna, ravi := who{k, w.must(k, register).Customer}, w.person("Ravi")
	w.account(anna, anna.id)
	couple := w.must(anna.key, Request{Action: "create", Kind: "group", Profile: &Profile{Name: "Couple"}}).Customer
	w.refuse(ErrAccounts, anna.key, Request{Action: "forget"})
	w.must(anna.key, Request{Action: "invite", Customer: couple, Person: ravi.id})
	w.must(ravi.key, Request{Action: "accept", Customer: couple})
	w.must(anna.key, Request{Action: "leave", Customer: couple})
	w.sent()
	var sealed, key []byte
	w.s.people.QueryRow(`SELECT sealed FROM profile WHERE customer_id = ?`, anna.id[:]).Scan(&sealed)
	w.s.keys.QueryRow(`SELECT key FROM profile_key WHERE customer_id = ?`, anna.id[:]).Scan(&key)
	r := Request{No: NewID(w.clock.Load()), Action: "forget"}
	w.must(anna.key, r)
	w.must(anna.key, r)
	w.must(anna.key, register) // a late copy of the first request must not bring the name back
	if p, err := w.s.profile(anna.id); err != nil || p.Name != "" {
		t.Error("a late request brought the name back", p, err)
	}
	w.refuse(ErrPerson, anna.key, Request{Action: "show"})
	pub := node.Public(anna.key)
	files, _ := filepath.Glob(filepath.Join(w.dir, "*"))
	for _, f := range files {
		b, _ := os.ReadFile(f)
		for what, x := range map[string][]byte{"name": []byte("Anna-Kowalska"), "sealed name": sealed, "key": key, "signing key": pub[:]} {
			if len(x) == 0 || bytes.Contains(b, x) {
				t.Errorf("%s is still in %s", what, filepath.Base(f))
			}
		}
	}
	if rep := w.audit(); !rep.OK || rep.Lines != 1 {
		t.Errorf("%+v", rep)
	}

	// A crash after the first of the three steps is repaired at the next start.
	w.must(ravi.key, Request{Action: "show"})
	w.s.ledger.Exec(`UPDATE customer SET forgotten_ms = 1, public_key = NULL WHERE customer_id = ?`, ravi.id[:])
	w.s.Close()
	w.open()
	if p, err := w.s.profile(ravi.id); err != nil || p.Name != "" {
		t.Error("a forgotten name came back", p, err)
	}
}

// Somebody with the file changes the customer ledger. The database refuses the
// simple ways, and the audit finds the others.
func TestChangedLedger(t *testing.T) {
	w := start(t)
	anna, ravi := w.person("Anna"), w.person("Ravi")
	w.account(anna, anna.id)
	w.account(ravi, ravi.id)
	w.sent()
	for _, q := range []string{
		`UPDATE customer_entry SET customer_id = customer_id`,
		`DELETE FROM customer_entry`,
		`INSERT OR REPLACE INTO customer_entry SELECT * FROM customer_entry WHERE position = 1`,
	} {
		if _, err := w.s.ledger.Exec(q); err == nil {
			t.Error("the database accepted:", q)
		}
	}
	w.s.Close()
	good, err := os.ReadFile(LedgerPath(w.dir))
	if err != nil {
		t.Fatal(err)
	}
	if r := w.audit(); !r.OK || r.Lines != 2 {
		t.Fatalf("%+v", r)
	}
	free := `DROP TRIGGER customer_entry_no_change; DROP TRIGGER customer_entry_no_delete; PRAGMA foreign_keys = OFF;`
	for name, change := range map[string]func(*sql.DB) error{
		"another owner": func(db *sql.DB) error {
			_, err := db.Exec(free+`UPDATE customer_entry SET customer_id = ? WHERE position = 1`, ravi.id[:])
			return err
		},
		"last line removed": func(db *sql.DB) error {
			_, err := db.Exec(free + `DELETE FROM mark WHERE position = 2; DELETE FROM customer_entry WHERE position = 2`)
			return err
		},
		"another owner with a new hash": func(db *sql.DB) error {
			var l Line
			var no string
			var c, n, p []byte
			if err := db.QueryRow(`SELECT position, account_no, customer_id, utc_ms, transaction_code, narration_hash, previous_hash
				FROM customer_entry WHERE position = 2`).Scan(&l.Position, &no, &c, &l.UTCms, &l.Code, &n, &p); err != nil {
				return err
			}
			l.Account, _ = ParseAccountNo(no)
			l.Customer, l.Narration, l.Previous = anna.id, Hash(n), Hash(p)
			h := l.Hash()
			_, err := db.Exec(free+`UPDATE customer_entry SET customer_id = ?, entry_hash = ? WHERE position = 2`, anna.id[:], h[:])
			return err
		},
		"a mark hidden as waiting is no excuse for a missing line": func(db *sql.DB) error {
			_, err := db.Exec(free + `DELETE FROM mark; DELETE FROM customer_entry`)
			return err
		},
		"a stranger may act": func(db *sql.DB) error {
			_, err := db.Exec(`INSERT INTO may_act (customer_id, actor_id, role, from_ms) VALUES (?, ?, 'member', 1)`, anna.id[:], ravi.id[:])
			return err
		},
		"other detail": func(db *sql.DB) error {
			_, err := db.Exec(`UPDATE mark SET detail = '{}'`)
			return err
		},
	} {
		os.WriteFile(LedgerPath(w.dir), good, 0o600)
		db, err := open(LedgerPath(w.dir), schema)
		if err != nil {
			t.Fatal(err)
		}
		if err := change(db); err != nil {
			t.Fatal(name, err)
		}
		db.Close()
		if r := w.audit(); r.OK {
			t.Error("the audit did not notice:", name)
		}
	}
	os.WriteFile(LedgerPath(w.dir), good, 0o600)
	w.open()
}

func TestHTTP(t *testing.T) {
	w := start(t)
	srv := httptest.NewServer(w.s.Handler())
	defer srv.Close()
	core := &client.Client{G: w.n.G, Now: w.clock.Load}
	_, k, _ := ed25519.GenerateKey(nil)
	c := &Client{URL: srv.URL, Core: core, Key: k}
	a, err := c.Ask(Request{Action: "register", Profile: &Profile{Name: "Anna"}})
	if err != nil {
		t.Fatal(err)
	}
	_, acc, _ := ed25519.GenerateKey(nil)
	w.off.Store(true)
	time.AfterFunc(300*time.Millisecond, func() { w.off.Store(false) })
	if o, err := c.OpenAccount(a.Customer, acc, 0); err != nil || !o.Account.Valid() {
		t.Error(o, err)
	}
	if _, err := c.Ask(Request{Action: "register", Profile: &Profile{Name: ""}}); err == nil {
		t.Error("an empty name was accepted")
	}
	p, err := srv.Client().Post(srv.URL+"/v1/requests", "application/json", bytes.NewReader([]byte("{")))
	if err != nil || p.StatusCode != 400 {
		t.Error("a broken request", err)
	}
	p.Body.Close()
}
