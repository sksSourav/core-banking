package ledger

import (
	"encoding/binary"
	"math/rand/v2"
	"testing"

	. "corebank/internal/format"
)

func number(now int64, seq uint32) ID {
	id := NewID(now)
	binary.BigEndian.PutUint32(id[12:], seq)
	return id
}

func genesis() Genesis {
	return Genesis{Format: 1, Instance: ID{9}, Currency: "TST", OperatorKey: Hash{1}, CourtKey: Hash{2},
		IssuerKeys: [2]Hash{{3}, {4}}, FeeServerKeys: [2]Hash{{5}, {6}}, YearlyIssueLimit: 1_000_000,
		IssuanceAccount: MakeAccountNo(1), FeeAccount: MakeAccountNo(2),
		Fees: FeeTable{Version: 1, Maximum: 100, Zones: []string{"a", "b"}, Km: [][]int64{{0, 9}, {9, 0}},
			Bands: []Band{{MaxKm: 1, Staff: 11}}}}
}

// memory is a History that keeps everything. A place is 1 + the entry's index.
type memory struct {
	entries []Entry
	ids     map[ID]int64
}

func (m *memory) Find(id ID) (int64, bool) { l, ok := m.ids[id]; return l, ok }
func (m *memory) Entry(loc int64) (Entry, bool) {
	if loc < 1 || loc > int64(len(m.entries)) {
		return Entry{}, false
	}
	return m.entries[loc-1], true
}

// place does what the node does after every order.
func (m *memory) place(c *Core, es [][EntrySize]byte) {
	for i := range es {
		e, _, err := DecodeEntry(es[i][:])
		if err != nil {
			panic(err)
		}
		if p := c.Previous(i); p > 0 && m.entries[p-1].Account != e.Account {
			panic("wrong previous entry")
		}
		m.entries = append(m.entries, e)
		loc := int64(len(m.entries))
		if i == 0 {
			m.ids[e.Txn] = loc
		}
		c.Placed(i, loc)
	}
}

// model is a second, very simple ledger to compare with.
type model struct {
	balance, held, fees map[AccountNo]int64
	perDay              map[AccountNo]map[int64]int64
}

// TestRandom sends random orders, good and bad, and checks the six rules after
// every step against the simple model.
func TestRandom(t *testing.T) {
	steps := 150_000
	if testing.Short() {
		steps = 10_000
	}
	r := rand.New(rand.NewPCG(1, 2))
	g := genesis()
	mem := &memory{ids: map[ID]int64{}}
	c, err := New(g, mem)
	if err != nil {
		t.Fatal(err)
	}
	m := model{map[AccountNo]int64{}, map[AccountNo]int64{}, map[AccountNo]int64{}, map[AccountNo]map[int64]int64{}}
	nos := []AccountNo{g.IssuanceAccount, g.FeeAccount, MakeAccountNo(777)} // the last one does not exist
	type held struct {
		o     Order
		share int64
	}
	holds := map[ID]held{}
	corrected := map[ID]int64{}
	var paid, old []Order
	now, seq := int64(20_000)*DayMs, uint32(0)
	year := int64(0)
	accepted := map[Op]int{}
	refusedN := 0
	pick := func() AccountNo { return nos[r.IntN(len(nos))] }
	share := func(a AccountNo) int64 {
		if a == g.FeeAccount {
			return 0
		}
		return 50
	}
	owe := func(a AccountNo) {
		s := share(a)
		m.fees[a] += s
		if m.perDay[a] == nil {
			m.perDay[a] = map[int64]int64{}
		}
		m.perDay[a][DayOf(now)] += s
	}
	free := func(a AccountNo) int64 { return m.balance[a] - m.held[a] - m.fees[a] }

	for step := range steps {
		if step%1000 == 999 { // like a restart: only the copy, the history and open holds survive
			b := c.Copy().Encode()
			n, err := Restore(g, mem, b)
			if err != nil {
				t.Fatal(err)
			}
			for id, x := range c.txns {
				if x.State != Held && x.State != Done {
					n.Remember(id, x) // the memory above only knows entries
				}
			}
			c = n
		} else if step%97 == 0 { // old numbers move to the history
			for id, x := range c.txns {
				if x.State == Done && !id.Fresh(now) {
					c.Forget(id)
				}
			}
		}
		now += r.Int64N(60_000)
		for {
			id, ok := c.NextExpired(now)
			if !ok {
				break
			}
			if err := c.Expire(id, now); err != nil {
				t.Fatal(err)
			}
			h := holds[id]
			m.held[h.o.Account] -= h.o.Amount + share(h.o.Account)
			delete(holds, id)
		}
		for id, h := range holds {
			if h.o.HoldUntil <= now {
				t.Fatal("hold should have expired", id)
			}
		}
		seq++
		o := Order{Instance: g.Instance, Txn: number(now, seq), ValidUntil: now + 1000}
		want := true // what the model says
		k := r.IntN(100)
		switch {
		case k < 2 && len(nos) < 60:
			o.Op, o.Zone, o.PublicKey = OpOpen, uint32(r.IntN(3)), Hash{byte(seq), 7}
			want = o.Zone < 2
		case k < 8:
			o.Op, o.Role, o.Safety, o.Payee, o.Amount, o.Code = OpIssue, RoleIssuers, Standard, pick(), r.Int64N(4000)-100, CodeIssue
			_, exists := c.Account(o.Payee)
			want = exists && o.Payee != g.IssuanceAccount && o.Amount > 0 && year+o.Amount <= g.YearlyIssueLimit
			if now/DayMs/365 > 54 && !want && exists && o.Amount > 0 && o.Payee != g.IssuanceAccount {
				continue // the year may have changed; the limit has its own test
			}
		case k < 60:
			o.Op, o.Safety, o.Account, o.Payee, o.Amount, o.Code = OpPay, Standard, pick(), pick(), r.Int64N(3000)-20, 1000
			if k%4 == 0 {
				o.Op, o.HoldUntil = OpHold, now+r.Int64N(600_000)-1000
			}
			if r.IntN(30) == 0 {
				o.Payee, o.Code = g.IssuanceAccount, CodeBurn
			}
			_, a := c.Account(o.Account)
			_, b := c.Account(o.Payee)
			s := share(o.Account)
			minimum := int64(50)
			if o.Code == CodeBurn {
				s, minimum = 0, 1
			}
			want = a && b && o.Account != g.IssuanceAccount && o.Account != o.Payee && o.Amount >= minimum &&
				(o.Code == CodeBurn) == (o.Payee == g.IssuanceAccount) && free(o.Account) >= o.Amount+s &&
				(o.Op == OpPay || o.HoldUntil > now && o.Code != CodeBurn)
		case k < 75 && len(holds) > 0:
			for id, h := range holds {
				o.Txn, o.Op, o.Account = id, OpCommit, h.o.Account
				if r.IntN(3) == 0 {
					o.Op, o.Account = OpRelease, h.o.Payee
				}
				if r.IntN(5) == 0 {
					o.Account = pick()
				}
				side := h.o.Account
				if o.Op == OpRelease {
					side = h.o.Payee
				}
				want = o.Account == side
				break
			}
		case k < 82 && len(paid) > 0:
			p := paid[r.IntN(len(paid))]
			o.Op, o.Safety, o.Account, o.Payee, o.Related, o.Code = OpPay, Standard, p.Payee, p.Account, p.Txn, CodeCorrection
			o.Amount = 1 + r.Int64N(p.Amount+10)
			if r.IntN(2) == 0 {
				o.Role = RoleCourt
			}
			if r.IntN(6) == 0 {
				o.Account, o.Payee = o.Payee, o.Account
			}
			want = o.Account == p.Payee && corrected[p.Txn]+o.Amount <= p.Amount && free(o.Account) >= o.Amount
		case k < 84:
			o.Op, o.Role, o.Safety, o.Account, o.Code, o.Narration = OpMark, RoleCustomers, Standard, pick(), CodeLinked+uint32(r.IntN(2)), Hash{byte(seq), 1}
			_, exists := c.Account(o.Account)
			want = exists && o.Account != g.IssuanceAccount && o.Account != g.FeeAccount && o.Code == CodeLinked
		case k < 92:
			a := pick()
			day := DayOf(now) - r.Int64N(4)
			for i, d := range c.days {
				if r.IntN(2) == 0 {
					a, day = c.accounts[i.Account].No, i.Day
					o.First, o.Last, o.Count = d.First, d.Last, d.Count
				}
				break
			}
			o.Op, o.Role, o.Safety, o.Account, o.Payee, o.Code, o.Day = OpFee, RoleFeeServers, Standard, a, g.FeeAccount, CodeDailyFee, day
			o.Txn, o.ValidUntil, o.Amount = FeeTxn(g.Instance, a, day), 0, r.Int64N(120)
			res := m.perDay[a][day]
			want = res > 0 && day < DayOf(now) && o.Amount > 0 && o.Amount <= res && o.Count > 0
		case len(old) > 0:
			o = old[len(old)-1]
			if _, known := c.Tx(o.Txn); !known {
				// The restart above forgot all numbers; a real node reads the recent ones
				// again. So the core would rightly take this one as new.
				if o.Txn.Fresh(now) && o.ValidUntil >= now {
					continue
				}
				if _, err := c.Apply(&o, o.Digest(), now); err != ErrNumber && err != ErrExpired {
					t.Fatal("an old number was used again:", err)
				}
				continue
			}
			if _, err := c.Apply(&o, o.Digest(), now); err != ErrRepeat {
				t.Fatal("repeat was not recognised:", err)
			}
			o.Amount++
			if _, err := c.Apply(&o, o.Digest(), now); err != ErrReused {
				t.Fatal("changed repeat was not refused:", err)
			}
			continue
		default:
			continue
		}

		entriesBefore := c.Entries()
		es, err := c.Apply(&o, o.Digest(), now)
		if (err == nil) != want {
			t.Fatalf("core says %v, model says %v: %+v", err, want, o)
		}
		if err != nil {
			refusedN++
			if c.Entries() != entriesBefore {
				t.Fatal("a refused order left an entry")
			}
		} else {
			mem.place(c, es)
			accepted[o.Op]++
			var delta int64
			for i := range es {
				e, _, err := DecodeEntry(es[i][:])
				if err != nil {
					t.Fatal(err)
				}
				if e.Direction == Debit {
					delta -= e.Amount
				} else {
					delta += e.Amount
				}
			}
			if delta != 0 {
				t.Fatal("debit and credit differ")
			}
			move := func(o Order, fee bool) {
				m.balance[o.Account] -= o.Amount
				m.balance[o.Payee] += o.Amount
				if fee {
					owe(o.Account)
					owe(o.Payee)
				}
			}
			switch o.Op {
			case OpOpen:
				nos = append(nos, c.Newest())
			case OpIssue:
				o.Account = g.IssuanceAccount
				move(o, false)
				year += o.Amount
			case OpPay:
				move(o, o.Code == 1000)
				if o.Code == 1000 {
					paid = append(paid, o)
				}
				if o.Code == CodeCorrection {
					corrected[o.Related] += o.Amount
				}
				old = append(old, o)
			case OpHold:
				m.held[o.Account] += o.Amount + share(o.Account)
				holds[o.Txn] = held{o, 50}
			case OpCommit, OpRelease:
				h := holds[o.Txn].o
				m.held[h.Account] -= h.Amount + share(h.Account)
				delete(holds, o.Txn)
				if o.Op == OpCommit {
					move(h, true)
					paid = append(paid, h)
				}
			case OpFee:
				move(o, false)
				m.fees[o.Account] -= m.perDay[o.Account][o.Day]
				delete(m.perDay[o.Account], o.Day)
			}
		}
		if err := c.Check(); err != nil {
			t.Fatal(err)
		}
		for _, no := range nos {
			if a, ok := c.Account(no); ok && (a.Balance != m.balance[no] || a.Held != m.held[no] || a.Fees != m.fees[no]) {
				t.Fatalf("account %s: core %+v, model %d %d %d", no, a, m.balance[no], m.held[no], m.fees[no])
			}
		}
	}
	for _, op := range []Op{OpOpen, OpPay, OpHold, OpCommit, OpRelease, OpIssue, OpFee, OpMark} {
		if accepted[op] < 10 {
			t.Errorf("operation %d was hardly tested: %d", op, accepted[op])
		}
	}
	t.Logf("accepted %v, refused %d, accounts %d, entries %d", accepted, refusedN, len(nos), c.Entries())
}

func TestRefusals(t *testing.T) {
	g := genesis()
	mem := &memory{ids: map[ID]int64{}}
	c, _ := New(g, mem)
	now := int64(20_000) * DayMs
	id := func() ID { return NewID(now) }
	do := func(o Order) error {
		o.Instance = g.Instance
		if o.ValidUntil == 0 {
			o.ValidUntil = now + 1
		}
		es, err := c.Apply(&o, o.Digest(), now)
		mem.place(c, es)
		return err
	}
	open := func(k byte) AccountNo {
		o := Order{Op: OpOpen, Txn: id(), PublicKey: Hash{k}}
		if err := do(o); err != nil {
			t.Fatal(err)
		}
		return c.Newest()
	}
	a, b := open(1), open(2)
	issue := Order{Op: OpIssue, Role: RoleIssuers, Safety: 1, Txn: id(), Payee: a, Amount: 1_000_000, Code: CodeIssue}
	if err := do(issue); err != nil {
		t.Fatal(err)
	}
	pay := Order{Op: OpPay, Safety: 1, Account: a, Payee: b, Amount: 100, Code: 1000}
	try := func(want error, change func(*Order)) {
		t.Helper()
		o := pay
		o.Txn = id()
		change(&o)
		if err := do(o); err != want {
			t.Errorf("got %v, want %v", err, want)
		}
	}
	try(ErrLimit, func(o *Order) { *o = issue; o.Txn, o.Amount = id(), 1 })
	try(ErrGlobal, func(o *Order) { o.Safety = Global })
	try(ErrExpired, func(o *Order) { o.ValidUntil = now - 1 })
	try(ErrExpired, func(o *Order) { o.ValidUntil = now + MaxValidMs + 1 })
	try(ErrAmount, func(o *Order) { o.Amount = 49 })
	try(ErrAmount, func(o *Order) { o.Amount = -5 })
	try(ErrMoney, func(o *Order) { o.Amount = 1 << 62 })
	try(ErrMoney, func(o *Order) { o.Amount = 1<<63 - 1 })
	try(ErrSelf, func(o *Order) { o.Payee = a })
	try(ErrCode, func(o *Order) { o.Code = CodeIssue })
	try(ErrCode, func(o *Order) { o.Code = CodeDailyFee })
	try(ErrCode, func(o *Order) { o.Payee = g.IssuanceAccount })
	try(ErrNoAccount, func(o *Order) { o.Account = g.IssuanceAccount })
	try(ErrBadOrder, func(o *Order) { o.Role = RoleCourt })
	try(ErrBadOrder, func(o *Order) { o.Day = 1 })
	try(ErrBadOrder, func(o *Order) { o.Txn = ID{} })
	try(ErrNumber, func(o *Order) { o.Txn = NewID(now - NumberPastMs - 1) })
	try(ErrNumber, func(o *Order) { o.Txn = NewID(now + NumberFutureMs + 1) })
	try(ErrNumber, func(o *Order) { o.Txn = FeeTxn(g.Instance, a, DayOf(now)-1) })
	try(ErrBadOrder, func(o *Order) { o.Op = 99 })
	try(ErrHoldTime, func(o *Order) { o.Op, o.HoldUntil = OpHold, now+MaxHoldMs+1 })
	try(nil, func(o *Order) {})
	mark := func(want error, change func(*Order)) {
		t.Helper()
		try(want, func(o *Order) {
			*o = Order{Op: OpMark, Role: RoleCustomers, Safety: Standard, Txn: o.Txn, Account: a, Code: CodeChanged, Narration: Hash{1}}
			change(o)
		})
	}
	mark(nil, func(o *Order) {})
	mark(ErrBadOrder, func(o *Order) { o.Role = 0 })
	mark(ErrBadOrder, func(o *Order) { o.Role = RoleCourt })
	mark(ErrBadOrder, func(o *Order) { o.Amount = 1 })
	mark(ErrBadOrder, func(o *Order) { o.Payee = b })
	mark(ErrBadOrder, func(o *Order) { o.Narration = Hash{} })
	mark(ErrCode, func(o *Order) { o.Code = CodePayment })
	mark(ErrNoAccount, func(o *Order) { o.Account = g.FeeAccount })
	mark(ErrNoAccount, func(o *Order) { o.Account = g.IssuanceAccount })
	try(ErrCode, func(o *Order) { o.Code = CodeLinked }) // a payment cannot look like a mark
	o := pay
	o.Txn, o.Instance = id(), ID{8}
	if _, err := c.Apply(&o, o.Digest(), now); err != ErrInstance {
		t.Error("an order for another system was accepted")
	}
	now += 366 * DayMs // a new year
	try(nil, func(o *Order) { *o = issue; o.Txn, o.Amount, o.ValidUntil = id(), 1_000_000, 0 })
}
