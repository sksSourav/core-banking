// Package api is the door to the core: HTTP and JSON. It checks who is asking
// and passes signed orders inward. It cannot write to the ledger itself.
package api

import (
	"crypto/ed25519"
	_ "embed"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"

	. "corebank/internal/format"
	"corebank/internal/ledger"
	"corebank/internal/logs"
	"corebank/internal/node"
)

//go:embed console.html
var console []byte

const readWindowMs = 5 * 60 * 1000

// Server answers the requests.
type Server struct {
	N       func() *node.Node
	Log     *logs.Writer
	Issuers []ed25519.PrivateKey // only in demonstration mode
	// Forward passes a request to the server that leads. Nil without other servers.
	Forward func(w http.ResponseWriter, r *http.Request, leader int, failed func(http.ResponseWriter))

	mu    sync.Mutex
	desk  map[ID]proposal
	sec   int64
	lines int
}

type proposal struct {
	order SignedOrder
	slot  int
}

// Info is public.
type Info struct {
	Version    string      `json:"version"`
	Genesis    Genesis     `json:"genesis"`
	Money      int64       `json:"money"`
	Accounts   int         `json:"accounts"`
	Entries    uint64      `json:"entries"`
	Checkpoint *Checkpoint `json:"checkpoint"`
	UTCms      int64       `json:"utc_ms"`
	Demo       bool        `json:"demo"`
	// Copies are the servers that hold the ledger, as the leader sees them.
	Copies []node.CopyState `json:"copies"`
}

// Balance is what a holder sees.
type Balance struct {
	Account   AccountNo `json:"account"`
	Zone      uint32    `json:"zone"`
	Balance   int64     `json:"balance"`
	Held      int64     `json:"held"`
	Fees      int64     `json:"fees_reserved"`
	Available int64     `json:"available"`
	Position  uint64    `json:"position"`
}

// Line is one entry of a statement, ready to be checked by the holder.
type Line struct {
	Txn           ID        `json:"txn"`
	Corresponding AccountNo `json:"corresponding"`
	Related       ID        `json:"related"`
	Position      uint64    `json:"position"`
	UTCms         int64     `json:"utc_ms"`
	Amount        int64     `json:"amount"`
	BalanceAfter  int64     `json:"balance_after"`
	FeeReserved   int64     `json:"fee_reserved"`
	Code          uint32    `json:"code"`
	FeeTable      uint32    `json:"fee_table"`
	Direction     uint8     `json:"direction"`
	Safety        uint8     `json:"safety"`
	Narration     Hash      `json:"narration"`
	Previous      Hash      `json:"previous"`
	Hash          Hash      `json:"hash"`
}

// Page is a part of a statement. Next is where the older part begins, or 0.
type Page struct {
	Lines []Line `json:"entries"`
	Next  int64  `json:"next"`
}

// Entry rebuilds the ledger entry, so that a client can hash it again.
func (l *Line) Entry(a AccountNo) Entry {
	return Entry{Txn: l.Txn, Account: a, Corresponding: l.Corresponding, Related: l.Related, Position: l.Position,
		UTCms: l.UTCms, Amount: l.Amount, BalanceAfter: l.BalanceAfter, FeeReserved: l.FeeReserved, Code: l.Code,
		FeeTable: l.FeeTable, Direction: l.Direction, Safety: l.Safety, Narration: l.Narration, Previous: l.Previous}
}

// Proof ties an account's last position to a public checkpoint.
type Proof struct {
	Checkpoint Checkpoint `json:"checkpoint"`
	Position   uint64     `json:"position"`
	Last       Hash       `json:"last"`
	Steps      []Step     `json:"steps"`
}

// FeeAnswer tells a fee server what happened to its proposals.
type FeeAnswer struct {
	Posted  int `json:"posted"`
	Waiting int `json:"waiting"` // the other fee server has not answered yet
	Differs int `json:"differs"` // the other fee server got another result
	Refused int `json:"refused"`
}

// Version of the software.
const Version = "0.4.0-dev"

// Handlers gives all routes twice. outer is for people: a server that does not
// lead passes the request on. inner is for requests that were passed on; it never
// does that again, so nothing can go around in a circle.
func (s *Server) Handlers() (outer, inner http.Handler) {
	s.desk = map[ID]proposal{}
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
		w.Write(console)
	})
	m.HandleFunc("GET /v1/info", s.info)
	m.HandleFunc("POST /v1/orders", s.orders)
	m.HandleFunc("POST /v1/fees", s.fees)
	m.HandleFunc("GET /v1/checkpoints", s.checkpoints)
	m.HandleFunc("GET /v1/accounts/{no}", s.holder(s.balance))
	m.HandleFunc("GET /v1/accounts/{no}/entries", s.holder(s.entries))
	m.HandleFunc("GET /v1/accounts/{no}/proof", s.holder(s.proof))
	if len(s.Issuers) == 2 {
		m.HandleFunc("POST /demo/grant", s.grant)
	}
	all := func(w http.ResponseWriter, r *http.Request, pass bool) {
		defer func() {
			if p := recover(); p == http.ErrAbortHandler {
				panic(p) // the connection to the leader broke in the middle of an answer
			} else if p != nil {
				s.Log.Write(logs.Critical, "A3012", "", nil)
				w.WriteHeader(http.StatusInternalServerError)
			}
		}()
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		if st := s.N().Status(); !st.Leading && r.URL.Path != "/" {
			if !pass || s.Forward == nil || st.Leader == 0 || st.Leader == st.Self {
				s.refuse(w, ID{}, s.N().NoLeader())
				return
			}
			s.Forward(w, r, st.Leader, func(w http.ResponseWriter) { s.refuse(w, ID{}, node.ErrUnsure) })
			return
		}
		m.ServeHTTP(w, r)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { all(w, r, true) }),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { all(w, r, false) })
}

// note logs a refusal, at most 50 a second so that nobody can fill the disk.
func (s *Server) note(code, tx string, data map[string]any) {
	s.mu.Lock()
	if now := time.Now().Unix(); now != s.sec {
		s.sec, s.lines = now, 0
	}
	s.lines++
	ok := s.lines <= 50
	s.mu.Unlock()
	if ok {
		level := logs.Info
		if code == "A3003" || code == "A3005" {
			level = logs.Warning
		}
		s.Log.Write(level, code, tx, data)
	}
}

func send(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// Failure is the JSON of every refusal.
type Failure struct {
	Code string `json:"error"`
	Text string `json:"message"`
}

func (s *Server) refuse(w http.ResponseWriter, tx ID, err error) {
	var e *ledger.Error
	if !errors.As(err, &e) {
		s.Log.Write(logs.Critical, "A3012", "", nil)
		send(w, http.StatusInternalServerError, Failure{"internal", "internal error"})
		return
	}
	id := ""
	if !tx.IsZero() {
		id = tx.String()
	}
	status, code := http.StatusUnprocessableEntity, "A3001"
	switch e {
	case node.ErrSignature:
		status, code = http.StatusUnauthorized, "A3003"
	case node.ErrBusy:
		status, code = http.StatusServiceUnavailable, "A3005"
	case node.ErrStopped, node.ErrDisk, node.ErrNoLeader, node.ErrUnsure:
		status = http.StatusServiceUnavailable
	}
	s.note(code, id, map[string]any{"reason": e.Code})
	send(w, status, Failure{e.Code, e.Text})
}

func (s *Server) body(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		s.note("A3010", "", nil)
		send(w, http.StatusBadRequest, Failure{"unreadable", "the request is not valid JSON for this address"})
		return false
	}
	return true
}

func (s *Server) info(w http.ResponseWriter, _ *http.Request) {
	i := Info{Version: Version, Genesis: s.N().G, UTCms: s.N().Now(), Demo: len(s.Issuers) == 2, Copies: s.N().Status().Copies}
	if err := s.N().View(func(c *ledger.Core) { i.Money, i.Accounts, i.Entries = c.Money(), c.Accounts(), c.Entries() }); err != nil {
		s.refuse(w, ID{}, err)
		return
	}
	if c := s.N().Sealed(); c != nil {
		i.Checkpoint = &c.Checkpoint
	}
	send(w, http.StatusOK, i)
}

func (s *Server) orders(w http.ResponseWriter, r *http.Request) {
	var o SignedOrder
	if !s.body(w, r, 8<<10, &o) {
		return
	}
	rc, err := s.N().Submit(r.Context(), &o)
	if err != nil {
		s.refuse(w, o.Txn, err)
		return
	}
	if rc.Repeated {
		s.note("A3004", o.Txn.String(), nil)
	}
	send(w, http.StatusOK, rc)
}

// fees collects the results of the two fee servers. Only when both signed
// exactly the same order does it go to the core.
func (s *Server) fees(w http.ResponseWriter, r *http.Request) {
	var list []SignedOrder
	if !s.body(w, r, 8<<20, &list) {
		return
	}
	var a FeeAnswer
	for _, o := range list {
		slot := 0
		if o.Sigs[0] == (Sig{}) {
			slot = 1
		}
		b, k := o.Encode(), s.N().G.FeeServerKeys[slot]
		if o.Op != OpFee || o.Sigs[1-slot] != (Sig{}) || !ed25519.Verify(k[:], b[:], o.Sigs[slot][:]) {
			s.refuse(w, ID{}, node.ErrSignature)
			return
		}
		s.mu.Lock()
		other, ok := s.desk[o.Txn]
		if !ok || other.slot == slot {
			s.desk[o.Txn] = proposal{o, slot}
			s.mu.Unlock()
			a.Waiting++
			continue
		}
		if other.order.Order != o.Order {
			s.mu.Unlock()
			s.Log.Write(logs.Error, "A3011", o.Txn.String(), nil)
			a.Differs++
			continue
		}
		delete(s.desk, o.Txn)
		s.mu.Unlock()
		o.Sigs[1-slot] = other.order.Sigs[1-slot]
		if _, err := s.N().Submit(r.Context(), &o); err != nil {
			var e *ledger.Error
			if errors.As(err, &e) {
				s.note("A3001", o.Txn.String(), map[string]any{"reason": e.Code})
			}
			a.Refused++
			continue
		}
		a.Posted++
	}
	if a.Refused > 0 {
		s.Log.Write(logs.Error, "A3006", "", map[string]any{"refused": a.Refused})
	}
	send(w, http.StatusOK, a)
}

func (s *Server) checkpoints(w http.ResponseWriter, r *http.Request) {
	from, _ := strconv.ParseUint(r.URL.Query().Get("from"), 10, 64)
	cps, err := s.N().Checkpoints(from, 1000)
	if err != nil {
		s.refuse(w, ID{}, err)
		return
	}
	send(w, http.StatusOK, cps)
}

// holder lets only the account's own key read the account.
func (s *Server) holder(next func(http.ResponseWriter, *http.Request, AccountNo)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, err := ParseAccountNo(r.PathValue("no"))
		t, err2 := strconv.ParseInt(r.Header.Get("X-Time"), 10, 64)
		var sig Sig
		err3 := sig.UnmarshalText([]byte(r.Header.Get("X-Signature")))
		if err != nil || err2 != nil || err3 != nil {
			send(w, http.StatusBadRequest, Failure{"unreadable", "account number, X-Time or X-Signature is missing or wrong"})
			return
		}
		key, ok := s.N().Key(a)
		now := s.N().Now()
		if !ok || t < now-readWindowMs || t > now+readWindowMs ||
			!ed25519.Verify(key[:], ReadRequest(s.N().G.Instance, a, t), sig[:]) {
			s.refuse(w, ID{}, node.ErrSignature)
			return
		}
		next(w, r, a)
	}
}

func (s *Server) balance(w http.ResponseWriter, _ *http.Request, no AccountNo) {
	var a ledger.Account
	if err := s.N().View(func(c *ledger.Core) { a, _ = c.Account(no) }); err != nil {
		s.refuse(w, ID{}, err)
		return
	}
	send(w, http.StatusOK, Balance{no, a.Zone, a.Balance, a.Held, a.Fees, a.Available(), a.Position})
}

func (s *Server) entries(w http.ResponseWriter, r *http.Request, no AccountNo) {
	from, _ := strconv.ParseInt(r.URL.Query().Get("from"), 10, 64)
	st, next, err := s.N().Statement(no, from, 100)
	if err != nil {
		s.refuse(w, ID{}, err)
		return
	}
	out := make([]Line, 0, len(st))
	for _, e := range st {
		out = append(out, Line{e.Txn, e.Corresponding, e.Related, e.Position, e.UTCms, e.Amount, e.BalanceAfter,
			e.FeeReserved, e.Code, e.FeeTable, e.Direction, e.Safety, e.Narration, e.Previous, e.Hash})
	}
	send(w, http.StatusOK, Page{out, next})
}

func (s *Server) proof(w http.ResponseWriter, _ *http.Request, no AccountNo) {
	c := s.N().Sealed()
	if c == nil || c.Tree == nil {
		send(w, http.StatusNotFound, Failure{"not_sealed", "no checkpoint yet; try again in a few seconds"})
		return
	}
	leaf, steps, ok := c.Tree.Prove(no)
	if !ok {
		send(w, http.StatusNotFound, Failure{"not_sealed", "the account is newer than the last checkpoint; try again in a few seconds"})
		return
	}
	send(w, http.StatusOK, Proof{c.Checkpoint, leaf.Position, leaf.Last, steps})
}

// grant gives out test money. It exists only in demonstration mode.
func (s *Server) grant(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Account AccountNo `json:"account"`
	}
	if !s.body(w, r, 1<<10, &q) {
		return
	}
	o := SignedOrder{Order: Order{Op: OpIssue, Role: RoleIssuers, Safety: Standard, Instance: s.N().G.Instance,
		Txn: NewID(s.N().Now()), Payee: q.Account, Amount: 100 * Micros, Code: CodeIssue, ValidUntil: s.N().Now() + 60_000}}
	o.Sign(0, s.Issuers[0])
	o.Sign(1, s.Issuers[1])
	rc, err := s.N().Submit(r.Context(), &o)
	if err != nil {
		s.refuse(w, o.Txn, err)
		return
	}
	send(w, http.StatusOK, rc)
}
