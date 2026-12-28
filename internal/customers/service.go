package customers

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"corebank/internal/auth"
	"corebank/internal/client"
	. "corebank/internal/format"
	"corebank/internal/logs"
)

// Error is a reason that a person may see.
type Error struct{ Code, Text string }

func (e *Error) Error() string { return e.Text }

func refuse(code, text string) *Error { return &Error{code, text} }

var (
	ErrSignature = refuse("wrong_signature", "the signature is missing or wrong")
	ErrNumber    = refuse("bad_number", "the request number must be new: made in the last 10 minutes")
	ErrReused    = refuse("number_reused", "this request number was already used for something else")
	ErrRights    = refuse("no_right", "you may not act for this customer, or it does not exist")
	ErrPerson    = refuse("no_person", "there is no such person")
	ErrKind      = refuse("bad_kind", "the kind must be organisation, group or protected")
	ErrName      = refuse("bad_name", "a name is required, with at most 200 letters")
	ErrInvite    = refuse("no_invitation", "there is no open invitation")
	ErrLast      = refuse("last_one", "somebody must still be able to act; invite another person first")
	ErrGuardian  = refuse("only_court", "only a court can choose a new guardian")
	ErrOrder     = refuse("bad_order", "this is not a valid order to open an account in this system")
	ErrWaiting   = refuse("waiting", "the core does not answer; the request is saved and is carried out later")
	ErrAccounts  = refuse("still_acting", "you still act for someone else, or an account is just being opened for you")
	ErrKnown     = refuse("already_known", "this key already belongs to a person")
)

// Core is what this layer needs from ring 0. client.Client has it.
type Core interface {
	Send(*SignedOrder) (*Receipt, error)
}

// Service is the running customer layer.
type Service struct {
	Clock func() int64

	g    Genesis
	key  ed25519.PrivateKey
	core Core
	log  *logs.Writer
	files

	sending sync.Mutex // one sender at a time, so marks go out in their order
	wake    chan struct{}
	stop    context.CancelFunc
	done    chan struct{}
}

// Open opens the files and begins to send what is still waiting.
func Open(dir string, g Genesis, key ed25519.PrivateKey, core Core, log *logs.Writer) (*Service, error) {
	if g.CustomerKey == (Hash{}) || Hash(key.Public().(ed25519.PublicKey)) != g.CustomerKey {
		return nil, errors.New("this is not the customer key of the system")
	}
	f, err := openFiles(dir)
	if err != nil {
		return nil, err
	}
	s := &Service{Clock: func() int64 { return time.Now().UnixMilli() }, g: g, key: key, core: core, log: log, files: f,
		wake: make(chan struct{}, 1), done: make(chan struct{})}
	var have []byte
	if _, err = f.ledger.Exec(`INSERT OR IGNORE INTO system VALUES (1, ?)`, g.Instance[:]); err == nil {
		err = f.ledger.QueryRow(`SELECT instance FROM system`).Scan(&have)
	}
	if err == nil && ID(have) != g.Instance {
		err = errors.New("the customer files belong to a different system")
	}
	if err != nil {
		f.close()
		return nil, err
	}
	if err := s.forgetRest(); err != nil {
		f.close()
		return nil, err
	}
	ctx, stop := context.WithCancel(context.Background())
	s.stop = stop
	go s.sendLoop(ctx)
	return s, nil
}

// forgetRest finishes what a crash interrupted.
func (s *Service) forgetRest() error {
	rows, err := s.ledger.Query(`SELECT customer_id FROM customer WHERE forgotten_ms IS NOT NULL`)
	if err != nil {
		return err
	}
	var gone [][]byte
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			rows.Close()
			return err
		}
		gone = append(gone, b)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, b := range gone {
		var left bool
		err := s.keys.QueryRow(`SELECT EXISTS (SELECT 1 FROM profile_key WHERE customer_id = ?)`, b).Scan(&left)
		if err == nil && !left {
			err = s.people.QueryRow(`SELECT EXISTS (SELECT 1 FROM profile WHERE customer_id = ?)`, b).Scan(&left)
		}
		if err == nil && left {
			err = s.forget(ID(b))
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) Close() {
	s.stop()
	<-s.done
	s.sending.Lock()
	defer s.sending.Unlock()
	s.files.close()
}

// tx runs fn in one transaction. Everything in it happens, or nothing.
func (s *Service) tx(fn func(*sql.Tx) error) error {
	t, err := s.ledger.Begin()
	if err != nil {
		return err
	}
	defer t.Rollback()
	if err := fn(t); err != nil {
		return err
	}
	return t.Commit()
}

// --- Requests ---

// Request is what a person signs. The number makes it safe to send it twice.
type Request struct {
	No     ID     `json:"no"`
	Action string `json:"action"`

	Customer ID           `json:"customer,omitzero"` // the customer it is about
	Person   ID           `json:"person,omitzero"`   // the other person: invited, removed or new guardian
	Kind     string       `json:"kind,omitempty"`
	Profile  *Profile     `json:"profile,omitempty"`
	Order    *SignedOrder `json:"order,omitempty"` // opens an account
	OrderSig Sig          `json:"order_signature,omitzero"`
}

// Answer to a request.
type Answer struct {
	Customer ID        `json:"customer,omitzero"`
	Account  AccountNo `json:"account,omitzero"`
	Receipt  *Receipt  `json:"receipt,omitempty"`
	View     *View     `json:"view,omitempty"`
}

// View is what somebody who may act for a customer sees.
type View struct {
	Customer    ID          `json:"customer"`
	Kind        string      `json:"kind"`
	Profile     Profile     `json:"profile"`
	Accounts    []AccountNo `json:"accounts"`
	Actors      []Actor     `json:"actors"`      // who may act for it
	ActsFor     []Actor     `json:"acts_for"`    // for whom it may act
	Invitations []Actor     `json:"invitations"` // open invitations to this person
}

// Actor is a customer with a role.
type Actor struct {
	Customer ID     `json:"customer"`
	Role     string `json:"role"`
}

// Signed is a request with its signature. Key is the signer's public key.
type Signed struct {
	Body []byte `json:"body"` // the exact JSON of the request
	Key  Hash   `json:"key"`
	Sig  Sig    `json:"signature"`
}

func toSign(instance ID, body []byte) []byte {
	return append(append([]byte("CBCR1"), instance[:]...), body...)
}

// Sign makes a signed request.
func Sign(instance ID, r *Request, key ed25519.PrivateKey) (Signed, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return Signed{}, err
	}
	return Signed{b, Hash(key.Public().(ed25519.PublicKey)), Sig(ed25519.Sign(key, toSign(instance, b)))}, nil
}

// OwnerProof is signed with the key of a new account. It says for which customer
// the account is, so nobody else can claim the order.
func OwnerProof(instance ID, customer ID, txn ID) []byte {
	b := append([]byte("CBCO1"), instance[:]...)
	return append(append(b, customer[:]...), txn[:]...)
}

const (
	kindPerson = "person"
	inviteMs   = 7 * DayMs
)

var roles = map[string]string{"organisation": "staff", "group": "member", "protected": "guardian"}

// Do carries out a request.
func (s *Service) Do(q *Signed) (*Answer, error) {
	if !ed25519.Verify(q.Key[:], toSign(s.g.Instance, q.Body), q.Sig[:]) {
		return nil, ErrSignature
	}
	var r Request
	if err := json.Unmarshal(q.Body, &r); err != nil {
		return nil, refuse("unreadable", "the request cannot be read")
	}
	now := s.Clock()
	if !r.No.Fresh(now) {
		return nil, ErrNumber
	}
	digest := sha256.Sum256(append(q.Key[:], q.Body...))
	a := &Answer{}
	var forget ID
	err := s.tx(func(t *sql.Tx) error {
		var old []byte
		var text string
		switch err := t.QueryRow(`SELECT digest, answer FROM request WHERE request_no = ?`, r.No[:]).Scan(&old, &text); {
		case err == nil:
			if Hash(old) != digest {
				return ErrReused
			}
			if err := json.Unmarshal([]byte(text), a); err != nil {
				return err
			}
			if kind, err := kindOf(t, a.Customer); err != nil || kind == "" {
				r.Profile = nil // forgotten since then; an old request must not bring the name back
				forget = a.Customer
				return err
			}
			return nil
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		me, err := person(t, q.Key)
		if err != nil {
			return err
		}
		if r.Action == "court" {
			if q.Key != s.g.CourtKey {
				return ErrSignature
			}
		} else if me.IsZero() != (r.Action == "register") {
			if me.IsZero() {
				return ErrPerson
			}
			return ErrKnown
		}
		if err := s.act(t, &r, me, q.Key, now, a); err != nil {
			return err
		}
		if r.Action == "forget" {
			a.Customer, forget = me, me
		}
		if r.Action == "show" {
			return nil // changes nothing, so there is nothing to remember
		}
		b, _ := json.Marshal(a)
		// A number holds its time in its first bytes, so old ones are easy to find.
		var oldest ID
		copy(oldest[:], stamp(now-2*RememberMs))
		if _, err := t.Exec(`DELETE FROM request WHERE request_no < ?`, oldest[:]); err != nil {
			return err
		}
		_, err = t.Exec(`INSERT INTO request VALUES (?, ?, ?)`, r.No[:], digest[:], string(b))
		return err
	})
	if err != nil {
		return nil, err
	}
	switch {
	case r.Profile != nil && !a.Customer.IsZero():
		// The profile is in another file, so it is saved after the customer. If the
		// power fails between them, the same request, sent again, repairs it.
		if err := s.seal(a.Customer, *r.Profile); err != nil {
			return nil, err
		}
	case !forget.IsZero():
		if err := s.forget(forget); err != nil {
			return nil, err
		}
	case r.Action == "open":
		return s.opened(r.Order.Txn)
	case r.Action == "show":
		if a.View.Profile, err = s.profile(r.Customer); err != nil {
			return nil, err
		}
	}
	s.poke()
	return a, nil
}

func stamp(ms int64) []byte {
	id := NewID(ms)
	return id[:6]
}

// person gives the person with this key, or zero.
func person(t *sql.Tx, key Hash) (id ID, err error) {
	var b []byte
	err = t.QueryRow(`SELECT customer_id FROM customer WHERE public_key = ? AND forgotten_ms IS NULL`, key[:]).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return id, nil
	}
	copy(id[:], b)
	return id, err
}

func kindOf(t *sql.Tx, id ID) (kind string, err error) {
	err = t.QueryRow(`SELECT kind FROM customer WHERE customer_id = ? AND forgotten_ms IS NULL`, id[:]).Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return kind, err
}

// mayAct: a person acts for themselves, the others through people.
func mayAct(t *sql.Tx, me, customer ID) (ok bool, err error) {
	if me == customer {
		return true, nil
	}
	err = t.QueryRow(`SELECT EXISTS (SELECT 1 FROM may_act WHERE customer_id = ? AND actor_id = ? AND until_ms IS NULL)`,
		customer[:], me[:]).Scan(&ok)
	return ok, err
}

func (s *Service) act(t *sql.Tx, r *Request, me ID, key Hash, now int64, a *Answer) error {
	if r.Profile != nil && (r.Profile.Name == "" || len([]rune(r.Profile.Name)) > 200 || len(r.Profile.Contact) > 1000) {
		return ErrName
	}
	create := func(kind string, key any) error {
		if r.Profile == nil {
			return ErrName
		}
		rand.Read(a.Customer[:]) // says nothing about the person
		_, err := t.Exec(`INSERT INTO customer (customer_id, kind, public_key, created_ms) VALUES (?, ?, ?, ?)`, a.Customer[:], kind, key, now)
		return err
	}
	// The other actions are about an existing customer.
	kind, role := "", ""
	if r.Action != "register" && r.Action != "create" {
		r.Customer = orMe(r.Customer, me)
		ok, err := mayAct(t, me, r.Customer)
		if err != nil {
			return err
		}
		if !ok && r.Action != "accept" && r.Action != "court" {
			return ErrRights
		}
		if kind, err = kindOf(t, r.Customer); err != nil {
			return err
		}
		if kind == "" {
			return ErrRights
		}
		role = roles[kind]
	}
	switch r.Action {
	case "register":
		if key == s.g.CourtKey {
			return ErrKnown
		}
		return create(kindPerson, key[:])

	case "create":
		if roles[r.Kind] == "" {
			return ErrKind
		}
		if err := create(r.Kind, nil); err != nil {
			return err
		}
		return addActor(t, a.Customer, me, roles[r.Kind], now)

	case "invite":
		if kind == kindPerson {
			return ErrKind
		}
		if kind == "protected" {
			return ErrGuardian
		}
		if k, err := kindOf(t, r.Person); err != nil || k != kindPerson {
			return or(err, ErrPerson)
		}
		if already, err := mayAct(t, r.Person, r.Customer); err != nil || already {
			return or(err, refuse("already_there", "this person may already act for it"))
		}
		_, err := t.Exec(`INSERT OR REPLACE INTO invitation VALUES (?, ?, ?, ?)`, r.Customer[:], r.Person[:], me[:], now+inviteMs)
		return err

	case "accept":
		// The invitation counts only while the person who gave it may still act.
		x, err := t.Exec(`DELETE FROM invitation WHERE customer_id = ? AND actor_id = ? AND until_ms > ? AND EXISTS (SELECT 1 FROM may_act m
			WHERE m.customer_id = invitation.customer_id AND m.actor_id = invitation.invited_by AND m.until_ms IS NULL)`, r.Customer[:], me[:], now)
		if err != nil {
			return err
		}
		if n, err := x.RowsAffected(); err != nil || n == 0 {
			return or(err, ErrInvite)
		}
		if err := addActor(t, r.Customer, me, role, now); err != nil {
			return err
		}
		return s.changed(t, r.Customer, CodeChanged, now)

	case "leave", "remove":
		who := me
		if r.Action == "remove" { // only an organisation chooses its people
			if who = r.Person; kind != "organisation" {
				return ErrRights
			}
		}
		if kind == "protected" {
			return ErrGuardian
		}
		if err := endActor(t, r.Customer, who, now); err != nil {
			return err
		}
		var left int
		if err := t.QueryRow(`SELECT count(*) FROM may_act WHERE customer_id = ? AND until_ms IS NULL`, r.Customer[:]).Scan(&left); err != nil || left == 0 {
			return or(err, ErrLast)
		}
		return s.changed(t, r.Customer, CodeChanged, now)

	case "court": // chooses a new guardian
		if kind != "protected" {
			return ErrKind
		}
		if k, err := kindOf(t, r.Person); err != nil || k != kindPerson {
			return or(err, ErrPerson)
		}
		if _, err := t.Exec(`UPDATE may_act SET until_ms = ? WHERE customer_id = ? AND until_ms IS NULL`, now, r.Customer[:]); err != nil {
			return err
		}
		if err := addActor(t, r.Customer, r.Person, role, now); err != nil {
			return err
		}
		return s.changed(t, r.Customer, CodeGuardian, now)

	case "open":
		return s.openAccount(t, r, now)

	case "forget":
		if r.Customer != me {
			return ErrRights
		}
		var busy bool
		if err := t.QueryRow(`SELECT EXISTS (SELECT 1 FROM may_act WHERE actor_id = ?1 AND until_ms IS NULL)
			OR EXISTS (SELECT 1 FROM opening JOIN order_out USING (transaction_no) WHERE customer_id = ?1 AND state = 'waiting')`, me[:]).Scan(&busy); err != nil || busy {
			return or(err, ErrAccounts)
		}
		if _, err := t.Exec(`DELETE FROM invitation WHERE actor_id = ?`, me[:]); err != nil {
			return err
		}
		_, err := t.Exec(`UPDATE customer SET forgotten_ms = ?, public_key = NULL WHERE customer_id = ?`, now, me[:])
		return err

	case "show":
		var err error
		a.View, err = view(t, r.Customer, kind, now)
		return err
	}
	return refuse("bad_action", "unknown action")
}

func or(err error, reason *Error) error {
	if err != nil {
		return err
	}
	return reason
}

func orMe(id, me ID) ID {
	if id.IsZero() {
		return me
	}
	return id
}

func addActor(t *sql.Tx, customer, actor ID, role string, now int64) error {
	_, err := t.Exec(`INSERT INTO may_act (customer_id, actor_id, role, from_ms) VALUES (?, ?, ?, ?)`, customer[:], actor[:], role, now)
	return err
}

func endActor(t *sql.Tx, customer, actor ID, now int64) error {
	x, err := t.Exec(`UPDATE may_act SET until_ms = ? WHERE customer_id = ? AND actor_id = ? AND until_ms IS NULL`, now, customer[:], actor[:])
	if err != nil {
		return err
	}
	if n, err := x.RowsAffected(); err != nil || n == 0 {
		return or(err, ErrRights)
	}
	return nil
}

func actors(t *sql.Tx, query string, args ...any) ([]Actor, error) {
	rows, err := t.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Actor{}
	for rows.Next() {
		var a Actor
		var b []byte
		if err := rows.Scan(&b, &a.Role); err != nil {
			return nil, err
		}
		copy(a.Customer[:], b)
		out = append(out, a)
	}
	return out, rows.Err()
}

func mayActNow(t *sql.Tx, id ID) ([]Actor, error) {
	return actors(t, `SELECT actor_id, role FROM may_act WHERE customer_id = ? AND until_ms IS NULL ORDER BY actor_id`, id[:])
}

func accounts(t *sql.Tx, id ID) ([]AccountNo, error) {
	rows, err := t.Query(`SELECT account_no FROM customer_entry WHERE customer_id = ? AND transaction_code = ? ORDER BY position`, id[:], CodeLinked)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AccountNo{}
	for rows.Next() {
		var text string
		if err := rows.Scan(&text); err != nil {
			return nil, err
		}
		no, err := ParseAccountNo(text)
		if err != nil {
			return nil, err
		}
		out = append(out, no)
	}
	return out, rows.Err()
}

func view(t *sql.Tx, id ID, kind string, now int64) (v *View, err error) {
	v = &View{Customer: id, Kind: kind}
	if v.Accounts, err = accounts(t, id); err != nil {
		return nil, err
	}
	if v.Actors, err = mayActNow(t, id); err != nil {
		return nil, err
	}
	if v.ActsFor, err = actors(t, `SELECT customer_id, role FROM may_act WHERE actor_id = ? AND until_ms IS NULL ORDER BY from_ms`, id[:]); err != nil {
		return nil, err
	}
	v.Invitations, err = actors(t, `SELECT customer_id, kind FROM invitation JOIN customer USING (customer_id) WHERE actor_id = ? AND until_ms > ?`, id[:], now)
	return v, err
}

// openAccount saves the order. It goes to the core only after that.
func (s *Service) openAccount(t *sql.Tx, r *Request, now int64) error {
	o := r.Order
	if o == nil || o.Op != OpOpen || o.Instance != s.g.Instance || o.PublicKey == (Hash{}) || !o.Txn.Fresh(now) ||
		o.ValidUntil < now || !auth.Verify(&s.g, o, Hash{}) ||
		!ed25519.Verify(o.PublicKey[:], OwnerProof(s.g.Instance, r.Customer, o.Txn), r.OrderSig[:]) {
		return ErrOrder
	}
	var used bool
	if err := t.QueryRow(`SELECT EXISTS (SELECT 1 FROM order_out WHERE transaction_no = ?)`, o.Txn[:]).Scan(&used); err != nil || used {
		return or(err, ErrReused)
	}
	if err := saveOrder(t, o, now); err != nil {
		return err
	}
	_, err := t.Exec(`INSERT INTO opening VALUES (?, ?)`, o.Txn[:], r.Customer[:])
	return err
}

func saveOrder(t *sql.Tx, o *SignedOrder, now int64) error {
	_, err := t.Exec(`INSERT INTO order_out (transaction_no, order_bytes, created_ms) VALUES (?, ?, ?)`, o.Txn[:], o.AppendTo(nil), now)
	return err
}

// changed writes a line for every account of a customer.
func (s *Service) changed(t *sql.Tx, customer ID, code uint32, now int64) error {
	list, err := accounts(t, customer)
	if err != nil {
		return err
	}
	for _, no := range list {
		if err := s.addLine(t, no, customer, code, now); err != nil {
			return err
		}
	}
	return nil
}

func detailOf(who []Actor) string {
	b, _ := json.Marshal(map[string]any{"may_act": who})
	return string(b)
}

// addLine writes one line of the customer ledger and saves the order for its
// mark, both in the same transaction.
func (s *Service) addLine(t *sql.Tx, no AccountNo, customer ID, code uint32, now int64) error {
	who, err := mayActNow(t, customer)
	if err != nil {
		return err
	}
	detail := detailOf(who)
	salt := make([]byte, 32)
	rand.Read(salt)
	l := Line{Position: 1, Account: no, Customer: customer, UTCms: now, Code: code, Narration: detailHash(salt, detail)}
	var last int64
	var hash []byte
	switch err := t.QueryRow(`SELECT position, utc_ms, entry_hash FROM customer_entry ORDER BY position DESC LIMIT 1`).Scan(&l.Position, &last, &hash); {
	case err == nil:
		l.Position++
		l.UTCms = max(now, last)
		copy(l.Previous[:], hash)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	h := l.Hash()
	if _, err := t.Exec(`INSERT INTO customer_entry VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, l.Position, no.String(), customer[:], l.UTCms, code,
		l.Narration[:], l.Previous[:], h[:]); err != nil {
		return err
	}
	o := s.markOrder(no, code, markHash(salt, h), now)
	if err := saveOrder(t, o, now); err != nil {
		return err
	}
	_, err = t.Exec(`INSERT INTO mark VALUES (?, ?, ?, ?)`, l.Position, salt, detail, o.Txn[:])
	return err
}

func (s *Service) markOrder(no AccountNo, code uint32, mark Hash, now int64) *SignedOrder {
	o := &SignedOrder{Order: Order{Op: OpMark, Role: RoleCustomers, Safety: Standard, Instance: s.g.Instance, Txn: NewID(now),
		Account: no, Code: code, Narration: mark, ValidUntil: now + 9*60_000}}
	o.Sign(0, s.key)
	return o
}

// --- Sending ---

func (s *Service) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Service) sendLoop(ctx context.Context) {
	defer close(s.done)
	for {
		if err := s.sendAll(ctx); err != nil && ctx.Err() == nil {
			s.log.Write(logs.Warning, "A3013", "", nil)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		}
	}
}

// sendAll sends every waiting order, oldest first.
func (s *Service) sendAll(ctx context.Context) error {
	for ctx.Err() == nil {
		more, err := s.sendNext(nil)
		if err != nil || !more {
			return err
		}
	}
	return ctx.Err()
}

// sendNext sends one waiting order, the given one or the oldest. It is safe to
// stop at any point: the order was saved first, and the core carries out an
// order only once, however often it gets it.
func (s *Service) sendNext(txn *ID) (bool, error) {
	s.sending.Lock()
	defer s.sending.Unlock()
	var raw []byte
	var err error
	if txn == nil {
		err = s.ledger.QueryRow(`SELECT order_bytes FROM order_out WHERE state = 'waiting' ORDER BY created_ms, rowid LIMIT 1`).Scan(&raw)
	} else {
		err = s.ledger.QueryRow(`SELECT order_bytes FROM order_out WHERE state = 'waiting' AND transaction_no = ?`, txn[:]).Scan(&raw)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	o, err := DecodeSignedOrder(raw)
	if err != nil {
		return false, err
	}
	rc, err := s.core.Send(&o)
	if err != nil && !client.Final(err) {
		return false, err
	}
	reason := err
	now := s.Clock()
	return true, s.tx(func(t *sql.Tx) error {
		state, answer := "done", ""
		if reason != nil {
			state, answer = "refused", reason.Error()
		} else {
			b, _ := json.Marshal(rc)
			answer = string(b)
		}
		if _, err := t.Exec(`UPDATE order_out SET state = ?, answer = ? WHERE transaction_no = ?`, state, answer, o.Txn[:]); err != nil {
			return err
		}
		if o.Op == OpOpen && reason == nil {
			var b []byte
			if err := t.QueryRow(`SELECT customer_id FROM opening WHERE transaction_no = ?`, o.Txn[:]).Scan(&b); err != nil {
				return err
			}
			return s.addLine(t, rc.Account, ID(b), CodeLinked, now)
		}
		if o.Op == OpMark && reason != nil {
			// The core never carried it out and never will, for example because it did
			// not answer for longer than the order was valid. So a new order is safe.
			var r *client.Refused
			if !errors.As(reason, &r) || r.Code != "order_expired" && r.Code != "bad_number" {
				s.log.Write(logs.Error, "A3014", o.Txn.String(), nil)
				return nil
			}
			n := s.markOrder(o.Account, o.Code, o.Narration, now)
			if err := saveOrder(t, n, now); err != nil {
				return err
			}
			_, err := t.Exec(`UPDATE mark SET transaction_no = ? WHERE transaction_no = ?`, n.Txn[:], o.Txn[:])
			return err
		}
		return nil
	})
}

// opened sends the order for a new account at once and tells the result.
func (s *Service) opened(txn ID) (*Answer, error) {
	_, err := s.sendNext(&txn)
	if err != nil {
		s.poke()
		return nil, ErrWaiting
	}
	var state, answer string
	if err := s.ledger.QueryRow(`SELECT state, answer FROM order_out WHERE transaction_no = ?`, txn[:]).Scan(&state, &answer); err != nil {
		return nil, err
	}
	s.poke() // the mark
	if state == "refused" {
		return nil, refuse("refused", "the core refused: "+answer)
	}
	a := &Answer{Receipt: new(Receipt)}
	if err := json.Unmarshal([]byte(answer), a.Receipt); err != nil {
		return nil, err
	}
	a.Account = a.Receipt.Account
	return a, nil
}

// Waiting is the number of orders that the core has not answered yet.
func (s *Service) Waiting() (n int, err error) {
	return n, s.ledger.QueryRow(`SELECT count(*) FROM order_out WHERE state = 'waiting'`).Scan(&n)
}
