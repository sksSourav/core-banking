// Package ledger is ring 0: accounts, balances, holds and entries.
//
// It has no clock, no disk, no network and no randomness. The same orders with
// the same times always give the same entries, so the log can be replayed.
// Exactly one goroutine may use a Core.
package ledger

import (
	"container/heap"
	"errors"
	"fmt"
	"math"
	"time"

	. "corebank/internal/format"
)

// Error is a refusal with a fixed code. A refused order changes nothing.
type Error struct {
	Code string // public, stable
	Text string
}

func (e *Error) Error() string { return e.Text }

func refuse(code, text string) *Error { return &Error{code, text} }

var (
	ErrRepeat     = refuse("already_done", "this transaction number was already used for this same order; nothing was done again")
	ErrReused     = refuse("number_reused", "this transaction number was already used for a different order")
	ErrBadOrder   = refuse("bad_order", "the order is not complete or has fields that do not belong to it")
	ErrInstance   = refuse("wrong_system", "the order was signed for a different currency system")
	ErrExpired    = refuse("order_expired", "the order is past its time limit, or its time limit is more than 24 hours away")
	ErrNoAccount  = refuse("no_account", "the account does not exist")
	ErrNoPayee    = refuse("no_payee", "the receiving account does not exist")
	ErrSelf       = refuse("same_account", "payer and payee are the same account")
	ErrAmount     = refuse("bad_amount", "the amount must be above zero and at least as large as one side's fee share")
	ErrMoney      = refuse("not_enough_money", "the available balance does not cover the amount and the fee share")
	ErrCode       = refuse("bad_code", "this transaction code is not allowed here")
	ErrGlobal     = refuse("no_global", "safety level Global needs copies abroad; version 0.1 has none")
	ErrZone       = refuse("no_zone", "the home zone does not exist")
	ErrNoHold     = refuse("no_hold", "there is no open hold with this number for this account")
	ErrHoldTime   = refuse("bad_hold_time", "a hold must end in the future and within 24 hours")
	ErrLimit      = refuse("issue_limit", "this would pass the yearly limit for new money")
	ErrCorrection = refuse("bad_correction", "a correction must go back from the receiver to the payer of one completed payment, up to its amount")
	ErrFeeDay     = refuse("day_not_sealed", "fees can be posted only for a day that has ended")
	ErrFeeNothing = refuse("no_fees_owed", "this account owes no fees for that day")
	ErrFeeWrong   = refuse("fee_mismatch", "the fee does not match the payments of that day or is above the reserved amount")
)

const (
	MaxValidMs = DayMs // how far ahead an order's time limit may be
	MaxHoldMs  = DayMs
)

// Account is what the core knows. It has no name and no customer.
type Account struct {
	No       AccountNo
	Key      Hash
	Zone     uint32
	Balance  int64
	Held     int64 // money reserved for pending payments, with their fee shares
	Fees     int64 // maximum fee shares not yet settled by the daily posting
	Position uint64
	Last     Hash
	LastSeq  uint64 // 1 + index of the last entry in the whole shard, 0 for none
}

func (a *Account) Available() int64 { return a.Balance - a.Held - a.Fees }

// State of a transaction number.
type State uint8

const (
	Done     State = 1
	Held     State = 2
	Released State = 3
	Expired  State = 4
)

func (s State) String() string {
	return [...]string{"unknown", "completed", "held", "released", "expired"}[s]
}

// Tx is what the core remembers about every transaction number.
type Tx struct {
	Digest       [16]byte
	Entry        uint64 // 1 + shard index of the first entry
	UTCms        int64
	Amount       int64
	Corrected    int64
	Payer, Payee uint32
	State        State
	Correctable  bool
	Two          bool // has a debit and a credit entry
}

type hold struct {
	amount, share, until int64
	narration            Hash
	payer, payee         uint32
	code                 uint32
	safety               uint8
}

type dayKey struct {
	account uint32
	day     int64
}

type dayFees struct {
	reserved           int64
	first, last, count uint64
}

type deadline struct {
	until int64
	txn   ID
}
type deadlines []deadline

func (d deadlines) Len() int           { return len(d) }
func (d deadlines) Less(i, j int) bool { return d[i].until < d[j].until }
func (d deadlines) Swap(i, j int)      { d[i], d[j] = d[j], d[i] }
func (d *deadlines) Push(x any)        { *d = append(*d, x.(deadline)) }
func (d *deadlines) Pop() any          { o := *d; x := o[len(o)-1]; *d = o[:len(o)-1]; return x }

// Core is one shard's ledger in memory.
type Core struct {
	G        Genesis
	accounts []Account
	index    map[AccountNo]uint32
	txns     map[ID]Tx
	holds    map[ID]hold
	due      deadlines
	days     map[dayKey]dayFees
	previous []uint64 // for each entry, LastSeq of the same account before it
	year     int
	issued   int64 // in that year

	out [2][EntrySize]byte
	n   int
}

// Account slots 0 and 1 are the system accounts.
const (
	issuance = 0
	feeSlot  = 1
)

// New starts an empty ledger with the two system accounts.
func New(g Genesis) (*Core, error) {
	if err := g.Check(); err != nil {
		return nil, err
	}
	c := &Core{G: g, index: map[AccountNo]uint32{}, txns: map[ID]Tx{},
		holds: map[ID]hold{}, days: map[dayKey]dayFees{}}
	c.accounts = append(c.accounts, Account{No: g.IssuanceAccount}, Account{No: g.FeeAccount, Key: g.OperatorKey})
	c.index[g.IssuanceAccount], c.index[g.FeeAccount] = issuance, feeSlot
	return c, nil
}

// Apply carries out one order at time now (UTC ms, never going backwards). The
// signatures must have been checked already. The entries stay valid until the
// next call. On an error nothing has changed.
func (c *Core) Apply(o *Order, digest Hash, now int64) ([][EntrySize]byte, error) {
	c.n = 0
	if err := c.apply(o, [16]byte(digest[:16]), now); err != nil {
		return nil, err
	}
	return c.out[:c.n], nil
}

func (c *Core) apply(o *Order, digest [16]byte, now int64) error {
	if o.Txn.IsZero() {
		return ErrBadOrder
	}
	if o.Instance != c.G.Instance {
		return ErrInstance
	}
	if o.Op == OpCommit || o.Op == OpRelease {
		return c.finishHold(o, now)
	}
	if old, ok := c.txns[o.Txn]; ok {
		if old.Digest == digest {
			return ErrRepeat
		}
		return ErrReused
	}
	if o.Op != OpFee && (o.ValidUntil < now || o.ValidUntil > now+MaxValidMs) {
		return ErrExpired
	}
	switch o.Op {
	case OpOpen:
		return c.open(o, digest, now)
	case OpPay, OpHold:
		return c.pay(o, digest, now)
	case OpIssue:
		return c.issue(o, digest, now)
	case OpFee:
		return c.fee(o, digest, now)
	}
	return ErrBadOrder
}

// only reports whether o has no fields set besides the allowed ones, which the
// caller copies into want. It keeps meaningless data out of the log.
func only(o *Order, want Order) bool {
	want.Op, want.Role, want.Instance, want.Txn = o.Op, o.Role, o.Instance, o.Txn
	want.ValidUntil = o.ValidUntil
	return *o == want
}

func (c *Core) open(o *Order, digest [16]byte, now int64) error {
	if !only(o, Order{Zone: o.Zone, PublicKey: o.PublicKey}) || o.Role != RoleHolder || o.PublicKey == (Hash{}) {
		return ErrBadOrder
	}
	if int64(o.Zone) >= int64(len(c.G.Fees.Zones)) {
		return ErrZone
	}
	no := AccountCandidate(o.Instance, o.Txn, o.PublicKey, 0)
	for n := uint32(1); ; n++ {
		if _, taken := c.index[no]; !taken {
			break
		}
		no = AccountCandidate(o.Instance, o.Txn, o.PublicKey, n)
	}
	i := uint32(len(c.accounts))
	c.accounts = append(c.accounts, Account{No: no, Key: o.PublicKey, Zone: o.Zone})
	c.index[no] = i
	c.txns[o.Txn] = Tx{Digest: digest, UTCms: now, Payer: i, State: Done, Entry: c.nextSeq()}
	c.write(i, Entry{Txn: o.Txn, UTCms: now, Code: CodeOpened, Safety: Standard})
	return nil
}

func (c *Core) pay(o *Order, digest [16]byte, now int64) error {
	if !only(o, Order{Safety: o.Safety, Account: o.Account, Payee: o.Payee, Related: o.Related,
		Amount: o.Amount, Code: o.Code, HoldUntil: o.HoldUntil, Narration: o.Narration}) {
		return ErrBadOrder
	}
	if o.Safety == Global {
		return ErrGlobal
	}
	if o.Safety != Standard || (o.Op == OpPay) != (o.HoldUntil == 0) {
		return ErrBadOrder
	}
	from, ok := c.index[o.Account]
	if !ok || from == issuance {
		return ErrNoAccount
	}
	to, ok := c.index[o.Payee]
	if !ok {
		return ErrNoPayee
	}
	if from == to {
		return ErrSelf
	}
	if o.Amount <= 0 {
		return ErrAmount
	}

	var share int64
	switch {
	case o.Code == CodeCorrection:
		return c.correct(o, digest, now, from, to)
	case o.Role != RoleHolder || !o.Related.IsZero():
		return ErrBadOrder
	case (o.Code == CodeBurn) != (to == issuance):
		return ErrCode
	case o.Code == CodeBurn:
		if o.Op == OpHold {
			return ErrCode
		}
	case PaymentCodes[o.Code] != "":
		share = c.G.Fees.Share()
		if o.Amount < share {
			return ErrAmount
		}
	default:
		return ErrCode
	}

	p := &c.accounts[from]
	mine := c.shareOf(from, share)
	if av := p.Available(); o.Amount > av || o.Amount+mine > av {
		return ErrMoney
	}
	t := Tx{Digest: digest, UTCms: now, Amount: o.Amount, Payer: from, Payee: to, State: Done,
		Correctable: share > 0, Two: true}
	if o.Op == OpHold {
		if o.HoldUntil <= now || o.HoldUntil > now+MaxHoldMs {
			return ErrHoldTime
		}
		t.State = Held
		p.Held += o.Amount + mine
		c.txns[o.Txn] = t
		c.holds[o.Txn] = hold{amount: o.Amount, share: share, until: o.HoldUntil, narration: o.Narration,
			payer: from, payee: to, code: o.Code, safety: o.Safety}
		heap.Push(&c.due, deadline{o.HoldUntil, o.Txn})
		return nil
	}
	t.Entry = c.nextSeq()
	c.txns[o.Txn] = t
	c.move(from, to, share, Entry{Txn: o.Txn, UTCms: now, Amount: o.Amount, Code: o.Code,
		Safety: o.Safety, Narration: o.Narration})
	return nil
}

// correct sends money back. Only the receiver or a court can order it.
func (c *Core) correct(o *Order, digest [16]byte, now int64, from, to uint32) error {
	if o.Op != OpPay || (o.Role != RoleHolder && o.Role != RoleCourt) {
		return ErrBadOrder
	}
	old, ok := c.txns[o.Related]
	if !ok || !old.Correctable || old.State != Done || old.Payer != to || old.Payee != from ||
		o.Amount > old.Amount-old.Corrected {
		return ErrCorrection
	}
	if o.Amount > c.accounts[from].Available() {
		return ErrMoney
	}
	old.Corrected += o.Amount
	c.txns[o.Related] = old
	c.txns[o.Txn] = Tx{Digest: digest, UTCms: now, Amount: o.Amount, Payer: from, Payee: to,
		State: Done, Two: true, Entry: c.nextSeq()}
	c.move(from, to, 0, Entry{Txn: o.Txn, Related: o.Related, UTCms: now, Amount: o.Amount,
		Code: o.Code, Safety: o.Safety, Narration: o.Narration})
	return nil
}

func (c *Core) finishHold(o *Order, now int64) error {
	want := Order{Account: o.Account}
	if !only(o, want) || o.Role != RoleHolder {
		return ErrBadOrder
	}
	who, ok := c.index[o.Account]
	if !ok {
		return ErrNoAccount
	}
	t, ok := c.txns[o.Txn]
	if !ok {
		return ErrNoHold
	}
	side, end := t.Payer, Done
	if o.Op == OpRelease {
		side, end = t.Payee, Released
	}
	h, open := c.holds[o.Txn]
	if who != side {
		return ErrNoHold
	}
	if !open {
		if t.State == end {
			return ErrRepeat
		}
		return ErrNoHold
	}
	if o.ValidUntil < now || o.ValidUntil > now+MaxValidMs {
		return ErrExpired
	}
	if h.until <= now {
		return ErrNoHold
	}
	c.drop(o.Txn, h)
	t.State, t.UTCms = end, now
	if end == Done {
		t.Entry = c.nextSeq()
		c.move(h.payer, h.payee, h.share, Entry{Txn: o.Txn, UTCms: now, Amount: h.amount, Code: h.code,
			Safety: h.safety, Narration: h.narration})
	}
	c.txns[o.Txn] = t
	return nil
}

func (c *Core) drop(id ID, h hold) {
	c.accounts[h.payer].Held -= h.amount + c.shareOf(h.payer, h.share)
	delete(c.holds, id)
}

// NextExpired gives a hold whose time limit has passed.
func (c *Core) NextExpired(now int64) (ID, bool) {
	for len(c.due) > 0 && c.due[0].until <= now {
		if _, open := c.holds[c.due[0].txn]; open {
			return c.due[0].txn, true
		}
		heap.Pop(&c.due) // was committed or released
	}
	return ID{}, false
}

// Expire releases one hold after its time limit.
func (c *Core) Expire(id ID, now int64) error {
	h, ok := c.holds[id]
	if !ok || h.until > now {
		return ErrNoHold
	}
	c.drop(id, h)
	t := c.txns[id]
	t.State, t.UTCms = Expired, now
	c.txns[id] = t
	return nil
}

func (c *Core) issue(o *Order, digest [16]byte, now int64) error {
	if !only(o, Order{Safety: Standard, Payee: o.Payee, Amount: o.Amount, Code: CodeIssue, Narration: o.Narration}) ||
		o.Role != RoleIssuers {
		return ErrBadOrder
	}
	to, ok := c.index[o.Payee]
	if !ok || to == issuance {
		return ErrNoPayee
	}
	if o.Amount <= 0 {
		return ErrAmount
	}
	year, used := time.UnixMilli(now).UTC().Year(), int64(0)
	if year == c.year {
		used = c.issued
	}
	if o.Amount > c.G.YearlyIssueLimit-used || c.accounts[issuance].Balance < math.MinInt64/2 {
		return ErrLimit
	}
	c.year, c.issued = year, used+o.Amount
	c.txns[o.Txn] = Tx{Digest: digest, UTCms: now, Amount: o.Amount, Payer: issuance, Payee: to,
		State: Done, Two: true, Entry: c.nextSeq()}
	c.move(issuance, to, 0, Entry{Txn: o.Txn, UTCms: now, Amount: o.Amount, Code: CodeIssue,
		Safety: Standard, Narration: o.Narration})
	return nil
}

func (c *Core) fee(o *Order, digest [16]byte, now int64) error {
	if !only(o, Order{Safety: Standard, Account: o.Account, Payee: c.G.FeeAccount, Amount: o.Amount,
		Code: CodeDailyFee, Day: o.Day, First: o.First, Last: o.Last, Count: o.Count}) ||
		o.ValidUntil != 0 || o.Role != RoleFeeServers || o.Txn != FeeTxn(c.G.Instance, o.Account, o.Day) {
		return ErrBadOrder
	}
	i, ok := c.index[o.Account]
	if !ok {
		return ErrNoAccount
	}
	if DayOf(now) <= o.Day {
		return ErrFeeDay
	}
	k := dayKey{i, o.Day}
	d, ok := c.days[k]
	if !ok {
		return ErrFeeNothing
	}
	if o.Amount <= 0 || o.Amount > d.reserved || o.Count != d.count || o.First != d.first || o.Last != d.last {
		return ErrFeeWrong
	}
	delete(c.days, k)
	c.accounts[i].Fees -= d.reserved
	c.txns[o.Txn] = Tx{Digest: digest, UTCms: now, Amount: o.Amount, Payer: i, Payee: feeSlot,
		State: Done, Two: true, Entry: c.nextSeq()}
	c.move(i, feeSlot, 0, Entry{Txn: o.Txn, UTCms: now, Amount: o.Amount, Code: CodeDailyFee, Safety: Standard})
	return nil
}

// shareOf is the fee share an account must reserve. The fee account would only
// pay itself, so it reserves nothing.
func (c *Core) shareOf(i uint32, share int64) int64 {
	if i == feeSlot {
		return 0
	}
	return share
}

// move writes one debit and one equal credit. All checks are already done.
func (c *Core) move(from, to uint32, share int64, e Entry) {
	d := e
	d.Direction, d.Corresponding = Debit, c.accounts[to].No
	c.reserve(from, share, &d)
	c.write(from, d)
	e.Direction, e.Corresponding = Credit, c.accounts[from].No
	c.reserve(to, share, &e)
	c.write(to, e)
}

func (c *Core) reserve(i uint32, share int64, e *Entry) {
	if share = c.shareOf(i, share); share == 0 {
		return
	}
	e.FeeReserved = share
	a := &c.accounts[i]
	a.Fees += share
	k := dayKey{i, DayOf(e.UTCms)}
	d := c.days[k]
	if d.count == 0 {
		d.first = a.Position + 1
	}
	d.last = a.Position + 1
	d.count++
	d.reserved += share
	c.days[k] = d
}

func (c *Core) nextSeq() uint64 { return uint64(len(c.previous)) + 1 }

func (c *Core) write(i uint32, e Entry) {
	a := &c.accounts[i]
	switch e.Direction {
	case Debit:
		a.Balance -= e.Amount
	case Credit:
		a.Balance += e.Amount
	}
	a.Position++
	e.Account, e.Position, e.BalanceAfter = a.No, a.Position, a.Balance
	e.Previous, e.FeeTable = a.Last, c.G.Fees.Version
	a.Last = e.Encode(&c.out[c.n])
	c.n++
	c.previous = append(c.previous, a.LastSeq)
	a.LastSeq = uint64(len(c.previous))
}

// --- Reading ---

// Account gives a copy of one account.
func (c *Core) Account(no AccountNo) (Account, bool) {
	i, ok := c.index[no]
	if !ok {
		return Account{}, false
	}
	return c.accounts[i], true
}

// Tx gives what is known about a transaction number.
func (c *Core) Tx(id ID) (Tx, bool) { t, ok := c.txns[id]; return t, ok }

// Number gives the account number of an account slot in a Tx.
func (c *Core) Number(slot uint32) AccountNo { return c.accounts[slot].No }

// Accounts is the number of accounts, with the two system accounts.
func (c *Core) Accounts() int { return len(c.accounts) }

// Entries is the number of entries in the shard.
func (c *Core) Entries() uint64 { return uint64(len(c.previous)) }

// Money is all money in existence.
func (c *Core) Money() int64 { return -c.accounts[issuance].Balance }

// History lists the shard indexes of an account's entries, newest first,
// starting below position `before` (0 means from the newest).
func (c *Core) History(no AccountNo, before uint64, limit int) []uint64 {
	i, ok := c.index[no]
	if !ok {
		return nil
	}
	a := &c.accounts[i]
	pos, seq := a.Position, a.LastSeq
	var out []uint64
	for seq != 0 && len(out) < limit {
		if before == 0 || pos < before {
			out = append(out, seq-1)
		}
		pos, seq = pos-1, c.previous[seq-1]
	}
	return out
}

// Leaves copies what a checkpoint needs.
func (c *Core) Leaves() []Leaf {
	ls := make([]Leaf, len(c.accounts))
	for i := range c.accounts {
		a := &c.accounts[i]
		ls[i] = Leaf{a.No, a.Position, a.Last}
	}
	return ls
}

// Check adds everything up again. Tests use it after every step.
func (c *Core) Check() error {
	var sum int64
	held, fees := map[uint32]int64{}, map[uint32]int64{}
	for _, h := range c.holds {
		held[h.payer] += h.amount + c.shareOf(h.payer, h.share)
	}
	for k, d := range c.days {
		fees[k.account] += d.reserved
	}
	for i := range c.accounts {
		a := &c.accounts[i]
		sum += a.Balance
		if i != issuance && a.Available() < 0 {
			return fmt.Errorf("account %s is below zero", a.No)
		}
		if a.Held != held[uint32(i)] || a.Fees != fees[uint32(i)] {
			return fmt.Errorf("account %s has wrong holds or fees", a.No)
		}
	}
	if sum != 0 {
		return errors.New("balances do not add up to zero")
	}
	return nil
}
