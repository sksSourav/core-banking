// Package audit checks a copy of the log and answers yes or no.
//
// It does not use the ledger core. It reads the same bytes and works out
// everything again in its own way, so a mistake in the core shows up here.
package audit

import (
	"cmp"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"sync"
	"time"

	. "corebank/internal/format"
	"corebank/internal/store"
)

// Input is what an auditor receives. Only Log is required.
type Input struct {
	Log         string       // folder with the ledger files
	Checkpoints []Checkpoint // the operator's own list
	Witnessed   []Checkpoint // what a witness saw and kept
	Receipts    []Receipt    // receipts that people hand in
	Now         int64
}

// Finding is one thing that is wrong, with the place to look at.
type Finding struct {
	Check   int    `json:"check"` // number of the check in Checks
	Text    string `json:"text"`
	Batch   uint64 `json:"batch,omitempty"`
	Byte    int64  `json:"byte,omitempty"`
	Account string `json:"account,omitempty"`
	Txn     string `json:"txn,omitempty"`
}

// Checks are the questions the audit answers.
var Checks = []string{
	1: "No entry was changed, removed or reordered",
	2: "Every balance equals the sum of its entries, and none is below zero",
	3: "Every debit has its matching credit",
	4: "All balances add up to zero",
	5: "Every fee matches the published cost table",
	6: "Every movement was signed by the right people",
	7: "The log matches the checkpoints",
	8: "Every receipt handed in has its entries",
}

// Report is the result. The same input always gives the same report.
type Report struct {
	OK          bool           `json:"ok"`
	Complete    bool           `json:"complete"` // the whole log could be read
	Failed      map[int]int    `json:"failed"`   // check number: how many problems
	Findings    []Finding      `json:"findings"`
	Batches     uint64         `json:"batches"`
	Entries     uint64         `json:"entries"`
	Orders      uint64         `json:"orders"`
	Accounts    int            `json:"accounts"`
	Size        int64          `json:"bytes"`
	Money       int64          `json:"money"`
	FeesPosted  int64          `json:"fees_posted"`
	FeeDaysOpen int            `json:"fee_days_open"` // sealed account-days not posted yet
	LastHash    Hash           `json:"last_batch_hash"`
	Checkpoints int            `json:"checkpoints_matched"`
	Receipts    int            `json:"receipts_checked"`
	Codes       map[uint32]int `json:"entries_per_code"`
	UnsealedEnd int64          `json:"incomplete_bytes_at_end"`
}

const maxFindings = 100

type account struct {
	key      Hash
	zone     uint32
	balance  int64
	position uint64
	last     Hash
	loc      int64
}

type payment struct {
	payer, payee AccountNo
	amount, back int64
	normal       bool
}

type pending struct {
	order Order
}

type feeDay struct {
	account AccountNo
	day     int64
}
type feeSum struct {
	exact              int64
	first, last, count uint64
}

type auditor struct {
	in       Input
	rep      *Report
	g        Genesis
	started  bool
	accounts map[AccountNo]*account
	txns     map[ID]payment
	holds    map[ID]pending
	fees     map[feeDay]feeSum
	issued   map[int]int64
	hashes   map[uint64]Hash // batch hash wanted by a checkpoint
	receipts map[Hash]bool   // entry hashes named by receipts, seen yet
	batch    *store.Batch
	want     []Entry // entries the last order must have caused
	ended    *Ended  // and the end of a hold, if it closed one
	record   int64
	term     uint64 // of the last server that began to lead
	seal     uint64 // number of the last checkpoint that the log asked for

	sigs chan sigJob
	wg   sync.WaitGroup
	mu   sync.Mutex
}

type sigJob struct {
	key   Hash
	sig   Sig
	msg   [OrderSize]byte
	batch uint64
	txn   ID
}

var errStop = errors.New("stop")

// Run performs the audit. An error means the files could not be read at all.
func Run(in Input) (*Report, error) {
	a := &auditor{in: in, rep: &Report{Failed: map[int]int{}, Findings: []Finding{}, Codes: map[uint32]int{}},
		accounts: map[AccountNo]*account{}, txns: map[ID]payment{}, holds: map[ID]pending{},
		fees: map[feeDay]feeSum{}, issued: map[int]int64{}, hashes: map[uint64]Hash{},
		receipts: map[Hash]bool{}, sigs: make(chan sigJob, 4096)}
	for _, c := range append(append([]Checkpoint{}, in.Checkpoints...), in.Witnessed...) {
		a.hashes[c.Batch] = Hash{}
	}
	for _, r := range in.Receipts {
		for _, h := range r.Entries {
			if h != (Hash{}) {
				a.receipts[h] = false
			}
		}
	}
	for range runtime.NumCPU() {
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			for j := range a.sigs {
				if !ed25519.Verify(j.key[:], j.msg[:], j.sig[:]) {
					a.mu.Lock()
					a.add(Finding{Check: 6, Text: "wrong signature", Batch: j.batch, Txn: j.txn.String()})
					a.mu.Unlock()
				}
			}
		}()
	}
	tail, err := store.Read(in.Log, store.Cursor{}, a.read)
	close(a.sigs)
	a.wg.Wait()
	var damage *store.Damage
	switch {
	case errors.As(err, &damage):
		a.add(Finding{Check: 1, Text: damage.Text, Byte: damage.Offset})
	case err == errStop:
	case err != nil:
		return nil, err
	}
	a.rep.UnsealedEnd = tail
	if !a.started {
		a.fail(1, "the log has no readable start")
	} else if err == nil {
		a.rep.Complete = true
		a.finish()
	}
	a.rep.OK = len(a.rep.Failed) == 0
	slices.SortFunc(a.rep.Findings, func(x, y Finding) int {
		return cmp.Or(cmp.Compare(x.Check, y.Check), cmp.Compare(x.Batch, y.Batch), cmp.Compare(x.Byte, y.Byte),
			cmp.Compare(x.Txn, y.Txn), cmp.Compare(x.Text, y.Text))
	})
	a.rep.Findings = a.rep.Findings[:min(len(a.rep.Findings), maxFindings)]
	return a.rep, nil
}

func (a *auditor) add(f Finding) {
	a.rep.Failed[f.Check]++
	if len(a.rep.Findings) < 100*maxFindings {
		a.rep.Findings = append(a.rep.Findings, f)
	}
}

func (a *auditor) fail(check int, text string, args ...any) {
	f := Finding{Check: check, Text: fmt.Sprintf(text, args...), Byte: a.record}
	if a.batch != nil {
		f.Batch = a.batch.Seq
	}
	a.mu.Lock()
	a.add(f)
	a.mu.Unlock()
}

func (a *auditor) read(b *store.Batch) error {
	a.batch = b
	a.rep.Batches = b.Seq
	a.rep.LastHash, a.rep.Size = b.Hash, b.End.Offset
	if _, wanted := a.hashes[b.Seq]; wanted {
		a.hashes[b.Seq] = b.Hash
	}
	for i := range b.Records {
		r := &b.Records[i]
		a.record = r.Loc
		if !a.started {
			if r.Type != store.RecGenesis || json.Unmarshal(r.Data, &a.g) != nil || a.g.Check() != nil {
				a.fail(1, "the log does not begin with a valid first record")
				return errStop
			}
			a.started = true
			a.accounts[a.g.IssuanceAccount] = &account{}
			a.accounts[a.g.FeeAccount] = &account{key: a.g.OperatorKey}
			continue
		}
		if a.ended != nil && r.Type != store.RecEnded {
			a.fail(3, "the end of a hold is missing")
			a.ended = nil
		}
		if len(a.want) > 0 && r.Type != store.RecEntry && r.Type != store.RecEnded {
			a.fail(3, "an order without all of its entries")
			a.want = nil
		}
		switch r.Type {
		case store.RecOrder, store.RecPay:
			a.rep.Orders++
			s, err := b.Order(i, a.g.Instance)
			if err != nil {
				a.fail(6, "unreadable order: %v", err)
				continue
			}
			a.order(&s)
		case store.RecEntry:
			a.entry(r)
		case store.RecEnded:
			a.end(r.Data)
		case store.RecLeader:
			if len(r.Data) != 12 || binary.BigEndian.Uint64(r.Data) <= a.term {
				a.fail(1, "a server began to lead without a new term")
				continue
			}
			a.term = binary.BigEndian.Uint64(r.Data)
		case store.RecSeal:
			if len(r.Data) != 8 || binary.BigEndian.Uint64(r.Data) <= a.seal {
				a.fail(1, "a checkpoint with a wrong number")
				continue
			}
			a.seal = binary.BigEndian.Uint64(r.Data)
		default:
			a.fail(1, "unknown record")
		}
	}
	if len(a.want) > 0 || a.ended != nil {
		a.fail(3, "an order without all of its entries")
		a.want, a.ended = nil, nil
	}
	return nil
}

func (a *auditor) signed(s *SignedOrder, i int, key Hash) {
	if key == (Hash{}) {
		a.fail(6, "nobody can sign for this account")
		return
	}
	a.sigs <- sigJob{key, s.Sigs[i], s.Encode(), a.batch.Seq, s.Txn}
}

// order works out who had to sign and which entries must follow.
func (a *auditor) order(s *SignedOrder) {
	now := a.batch.UTCms
	if s.Instance != a.g.Instance {
		a.fail(6, "the order belongs to another system")
	}
	if s.Op != OpFee && (s.ValidUntil < now || s.ValidUntil > now+NumberPastMs) {
		a.fail(6, "the order was outside its time limit")
	}
	if s.Op == OpFee && s.Txn != FeeTxn(a.g.Instance, s.Account, s.Day) {
		a.fail(1, "a fee with a wrong transaction number")
	}
	if s.Op != OpCommit && s.Op != OpRelease {
		if s.Op != OpFee && !s.Txn.Fresh(now) {
			a.fail(1, "a transaction number that was not new")
		}
		if _, used := a.txns[s.Txn]; used {
			a.fail(1, "transaction number used twice")
			return
		}
		if _, used := a.holds[s.Txn]; used {
			a.fail(1, "transaction number used twice")
			return
		}
	}
	payer := a.accounts[s.Account]
	if s.Op != OpOpen && s.Op != OpIssue && payer == nil {
		a.fail(2, "an order for an account that does not exist")
		return
	}
	switch s.Op {
	case OpOpen:
		a.signed(s, 0, s.PublicKey)
		if int(s.Zone) >= len(a.g.Fees.Zones) {
			a.fail(5, "the home zone is not in the cost table")
			return
		}
		a.txns[s.Txn] = payment{}
		a.want = []Entry{{Txn: s.Txn, Code: CodeOpened, Safety: Standard}}
		no := AccountNo(0)
		for n := uint32(0); no == 0 || a.accounts[no] != nil; n++ {
			no = AccountCandidate(s.Instance, s.Txn, s.PublicKey, n)
		}
		a.want[0].Account = no
		a.accounts[no] = &account{key: s.PublicKey, zone: s.Zone}
	case OpPay:
		if s.Code == CodeCorrection {
			key := payer.key
			if s.Role == RoleCourt {
				key = a.g.CourtKey
			}
			a.signed(s, 0, key)
			old, ok := a.txns[s.Related]
			if !ok || !old.normal || old.payer != s.Payee || old.payee != s.Account || old.back+s.Amount > old.amount {
				a.fail(3, "a correction that does not match its original payment")
			}
			old.back += s.Amount
			a.txns[s.Related] = old
		} else {
			if s.Role != RoleHolder {
				a.fail(6, "only the account holder can order a payment")
			}
			a.signed(s, 0, payer.key)
		}
		a.move(&s.Order)
	case OpHold:
		a.signed(s, 0, payer.key)
		if PaymentCodes[s.Code] == "" || s.Role != RoleHolder {
			a.fail(6, "only ordinary payments can be held, by the account holder")
		}
		if s.HoldUntil <= now || s.HoldUntil > now+DayMs {
			a.fail(6, "a hold with a wrong time limit")
		}
		a.holds[s.Txn] = pending{s.Order}
	case OpCommit, OpRelease:
		h, ok := a.holds[s.Txn]
		if !ok || h.order.HoldUntil <= now {
			a.fail(3, "a hold was finished that was not open")
			return
		}
		who := h.order.Account
		if s.Op == OpRelease {
			who = h.order.Payee
		}
		if who != s.Account {
			a.fail(6, "a hold was finished by the wrong person")
		}
		a.signed(s, 0, payer.key)
		delete(a.holds, s.Txn)
		a.ended = &Ended{Txn: s.Txn, UTCms: now, State: Done, Digest: h.order.Digest().Short(), By: s.Account}
		if s.Op == OpRelease {
			a.ended.State = Released
			a.txns[s.Txn] = payment{}
			return
		}
		a.move(&h.order)
	case OpIssue:
		a.signed(s, 0, a.g.IssuerKeys[0])
		a.signed(s, 1, a.g.IssuerKeys[1])
		y := time.UnixMilli(now).UTC().Year()
		if a.issued[y] += s.Amount; a.issued[y] > a.g.YearlyIssueLimit {
			a.fail(4, "more new money than the yearly limit")
		}
		o := s.Order
		o.Account = a.g.IssuanceAccount
		a.move(&o)
	case OpFee:
		a.signed(s, 0, a.g.FeeServerKeys[0])
		a.signed(s, 1, a.g.FeeServerKeys[1])
		k := feeDay{s.Account, s.Day}
		f, ok := a.fees[k]
		if !ok || DayOf(now) <= s.Day || s.Amount != f.exact || s.Count != f.count || s.First != f.first || s.Last != f.last {
			a.fail(5, "a daily fee of %d does not match the exact fee of %d", s.Amount, f.exact)
		}
		delete(a.fees, k)
		a.rep.FeesPosted += s.Amount
		a.move(&s.Order)
	case OpMark:
		a.signed(s, 0, a.g.CustomerKey)
		if s.Role != RoleCustomers || !MarkCodes[s.Code] || s.Narration == (Hash{}) || s.Amount != 0 {
			a.fail(6, "a mark that does not follow the rules")
		}
		a.txns[s.Txn] = payment{}
		a.want = []Entry{{Txn: s.Txn, Account: s.Account, Code: s.Code, Safety: Standard, Narration: s.Narration}}
	default:
		a.fail(6, "unknown order")
	}
}

// move sets the debit and the credit that must follow.
func (a *auditor) move(o *Order) {
	normal := PaymentCodes[o.Code] != ""
	if !normal && o.Code != CodeCorrection && o.Code != CodeBurn && o.Code != CodeIssue && o.Code != CodeDailyFee {
		a.fail(3, "transaction code %d is not on the public list", o.Code)
	}
	if o.Amount <= 0 || o.Account == o.Payee || a.accounts[o.Payee] == nil {
		a.fail(3, "a movement without a valid amount or receiver")
		return
	}
	if (o.Account == a.g.IssuanceAccount) != (o.Code == CodeIssue) || (o.Payee == a.g.IssuanceAccount) != (o.Code == CodeBurn) {
		a.fail(4, "the issuance account was used for something else")
	}
	a.txns[o.Txn] = payment{o.Account, o.Payee, o.Amount, 0, normal}
	d := Entry{Txn: o.Txn, Account: o.Account, Corresponding: o.Payee, Related: o.Related, Amount: o.Amount,
		Code: o.Code, Direction: Debit, Safety: o.Safety, Narration: o.Narration}
	c := d
	c.Account, c.Corresponding, c.Direction = o.Payee, o.Account, Credit
	if normal {
		if d.Account != a.g.FeeAccount {
			d.FeeReserved = a.g.Fees.Maximum / 2
		}
		if c.Account != a.g.FeeAccount {
			c.FeeReserved = a.g.Fees.Maximum / 2
		}
	}
	a.want = []Entry{d, c}
}

func (a *auditor) entry(r *store.Record) {
	a.rep.Entries++
	previous, b, err := r.Entry()
	if err != nil {
		a.fail(1, "%v", err)
		return
	}
	e, h, err := DecodeEntry(b)
	if err != nil {
		a.fail(1, "%v", err)
		return
	}
	a.rep.Codes[e.Code]++
	if _, named := a.receipts[h]; named {
		a.receipts[h] = true
	}
	acc := a.accounts[e.Account]
	if acc == nil {
		a.fail(2, "an entry for an account that does not exist")
		return
	}
	if e.Position != acc.position+1 || e.Previous != acc.last {
		a.fail(1, "account %s: broken chain at position %d", e.Account, e.Position)
	}
	switch e.Direction {
	case Debit:
		acc.balance -= e.Amount
	case Credit:
		acc.balance += e.Amount
	default:
		if e.Amount != 0 || e.Code < 5000 {
			a.fail(2, "an entry without direction must have amount zero")
		}
	}
	if e.BalanceAfter != acc.balance {
		a.fail(2, "account %s: balance does not equal the sum of its entries at position %d", e.Account, e.Position)
	}
	if acc.balance < 0 && e.Account != a.g.IssuanceAccount {
		a.fail(2, "account %s is below zero at position %d", e.Account, e.Position)
	}
	if previous != acc.loc {
		a.fail(1, "account %s: entry %d points to a wrong place", e.Account, e.Position)
	}
	acc.position, acc.last, acc.loc = e.Position, h, r.Loc

	if len(a.want) == 0 {
		a.fail(3, "an entry that no order asked for")
		return
	}
	w := a.want[0]
	a.want = a.want[1:]
	w.Position, w.BalanceAfter, w.Previous = e.Position, e.BalanceAfter, e.Previous
	w.UTCms, w.FeeTable = a.batch.UTCms, a.g.Fees.Version
	if e != w {
		a.fail(3, "account %s: entry %d differs from its signed order", e.Account, e.Position)
	}
	if e.FeeReserved > 0 {
		k := feeDay{e.Account, DayOf(e.UTCms)}
		f := a.fees[k]
		if f.count == 0 {
			f.first = e.Position
		}
		f.last = e.Position
		f.count++
		f.exact += a.exactFee(acc, a.accounts[e.Corresponding]) / 2
		a.fees[k] = f
	}
}

// exactFee follows the published table: the cost of the first band that covers
// the distance, plus the shared part, rounded up to even, at most the maximum.
func (a *auditor) exactFee(x, y *account) int64 {
	t := &a.g.Fees
	if x == nil || y == nil {
		return 0
	}
	for _, b := range t.Bands {
		if t.Km[x.zone][y.zone] > b.MaxKm {
			continue
		}
		cost := (b.Latency + b.Processing + b.Energy + b.Staff + t.Shared + 1) / 2 * 2
		if cost < t.Maximum {
			return cost
		}
		break
	}
	return t.Maximum
}

// end checks the record that closes a hold. Without an order before it, only
// the time limit can have closed the hold.
func (a *auditor) end(b []byte) {
	e, err := DecodeEnded(b)
	if err != nil {
		a.fail(1, "%v", err)
		return
	}
	if a.ended == nil {
		h, ok := a.holds[e.Txn]
		if !ok || h.order.HoldUntil > a.batch.UTCms {
			a.fail(3, "a hold expired that should not")
			return
		}
		delete(a.holds, e.Txn)
		a.txns[e.Txn] = payment{}
		a.ended = &Ended{Txn: e.Txn, UTCms: a.batch.UTCms, State: Expired, Digest: h.order.Digest().Short()}
	}
	if e != *a.ended {
		a.fail(3, "the end of a hold differs from its order")
	}
	a.ended = nil
}

func (a *auditor) finish() {
	a.batch, a.record = nil, 0
	a.rep.Accounts = len(a.accounts)
	var sum int64
	leaves := make([]Leaf, 0, len(a.accounts))
	for no, acc := range a.accounts {
		sum += acc.balance
		leaves = append(leaves, Leaf{no, acc.position, acc.last})
	}
	if sum != 0 {
		a.fail(4, "balances add up to %d instead of zero", sum)
	}
	a.rep.Money = -a.accounts[a.g.IssuanceAccount].balance
	for k := range a.fees {
		if k.day < DayOf(a.in.Now) {
			a.rep.FeeDaysOpen++
		}
	}
	a.checkpoints("operator", a.in.Checkpoints, leaves)
	a.checkpoints("witness", a.in.Witnessed, leaves)
	a.rep.Receipts = len(a.in.Receipts)
	for _, r := range a.in.Receipts {
		if !r.SignedBy(a.g.OperatorKey) {
			a.fail(8, "receipt %s is not signed by the operator", r.Txn)
			continue
		}
		for _, h := range r.Entries {
			if h != (Hash{}) && !a.receipts[h] {
				a.fail(8, "receipt %s names an entry that is not in the ledger", r.Txn)
			}
		}
	}
}

func (a *auditor) checkpoints(who string, cps []Checkpoint, leaves []Leaf) {
	for _, c := range cps {
		switch {
		case !c.SignedBy(a.g.OperatorKey):
			a.fail(7, "%s checkpoint %d is not signed by the operator", who, c.Number)
		case c.Batch > a.rep.Batches:
			a.fail(7, "%s checkpoint %d covers batch %d, but the log ends at %d: confirmed history is missing", who, c.Number, c.Batch, a.rep.Batches)
		case a.hashes[c.Batch] != c.BatchHash:
			a.fail(7, "%s checkpoint %d shows a different history", who, c.Number)
		case c.Batch == a.rep.Batches && NewTree(leaves).Root() != c.Root:
			a.fail(7, "%s checkpoint %d has a different account fingerprint", who, c.Number)
		default:
			a.rep.Checkpoints++
		}
	}
}
