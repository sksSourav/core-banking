package ledger

import (
	"container/heap"
	"encoding/binary"
	"errors"
	"maps"
	"slices"

	. "corebank/internal/format"
)

// Copy is a copy of everything the core needs to go on without reading old
// entries. Recent transaction numbers are not part of it; they come from the
// ledger files. Taking the copy is quick, so payments hardly wait.
type Copy struct {
	accounts []Account
	holds    map[ID]Hold
	days     map[dayKey]dayFees
	back     map[ID]int64
	year     int
	issued   int64
	entries  uint64
}

// Copy takes the copy.
func (c *Core) Copy() *Copy {
	return &Copy{slices.Clone(c.accounts), maps.Clone(c.holds), maps.Clone(c.days), maps.Clone(c.back), c.year, c.issued, c.entries}
}

// Leaves copies what a checkpoint needs.
func (s *Copy) Leaves() []Leaf { return leaves(s.accounts) }

// Encode writes the copy; the order of the parts never changes, but the order
// inside the maps may.
func (s *Copy) Encode() []byte {
	b := make([]byte, 0, 64+len(s.accounts)*accountSize+len(s.days)*44+len(s.holds)*130)
	u64, u32 := binary.BigEndian.AppendUint64, binary.BigEndian.AppendUint32
	b = u64(b, uint64(s.year))
	b = u64(b, uint64(s.issued))
	b = u64(b, s.entries)
	b = u64(b, uint64(len(s.accounts)))
	for i := range s.accounts {
		a := &s.accounts[i]
		b = u64(b, uint64(a.No))
		b = append(b, a.Key[:]...)
		b = u32(b, a.Zone)
		b = u64(b, uint64(a.Balance))
		b = u64(b, uint64(a.Held))
		b = u64(b, uint64(a.Fees))
		b = u64(b, a.Position)
		b = append(b, a.Last[:]...)
		b = u64(b, uint64(a.Loc))
	}
	b = u64(b, uint64(len(s.holds)))
	for id, h := range s.holds {
		b = append(b, id[:]...)
		for _, v := range []int64{h.Amount, h.Share, h.Until, h.UTCms} {
			b = u64(b, uint64(v))
		}
		b = append(b, h.Narration[:]...)
		b = u32(u32(u32(b, h.Payer), h.Payee), h.Code)
		b = append(b, h.Safety)
		b = append(b, h.Digest[:]...)
	}
	b = u64(b, uint64(len(s.days)))
	for k, d := range s.days {
		b = u32(b, k.Account)
		for _, v := range []uint64{uint64(k.Day), uint64(d.Reserved), d.First, d.Last, d.Count} {
			b = u64(b, v)
		}
	}
	b = u64(b, uint64(len(s.back)))
	for id, v := range s.back {
		b = append(b, id[:]...)
		b = u64(b, uint64(v))
	}
	return b
}

const accountSize = 8 + 32 + 4 + 8*4 + 32 + 8

type decoder struct {
	b   []byte
	bad bool
}

func (d *decoder) take(n int) []byte {
	if len(d.b) < n {
		d.bad = true
		return make([]byte, n)
	}
	x := d.b[:n]
	d.b = d.b[n:]
	return x
}
func (d *decoder) u64() uint64 { return binary.BigEndian.Uint64(d.take(8)) }
func (d *decoder) i64() int64  { return int64(d.u64()) }
func (d *decoder) u32() uint32 { return binary.BigEndian.Uint32(d.take(4)) }

// count reads a length and refuses one that cannot fit in the rest.
func (d *decoder) count(size int) int {
	n := d.u64()
	if d.bad || n > uint64(len(d.b)/size) {
		d.bad = true
		return 0
	}
	return int(n)
}

// Restore builds a core from an encoded copy.
func Restore(g Genesis, old History, b []byte) (*Core, error) {
	c, err := New(g, old)
	if err != nil {
		return nil, err
	}
	d := &decoder{b: b}
	c.year, c.issued, c.entries = int(d.u64()), d.i64(), d.u64()
	n := d.count(accountSize)
	c.accounts = make([]Account, n)
	c.index = make(map[AccountNo]uint32, n)
	for i := range c.accounts {
		c.accounts[i] = Account{No: AccountNo(d.u64()), Key: Hash(d.take(32)), Zone: d.u32(), Balance: d.i64(),
			Held: d.i64(), Fees: d.i64(), Position: d.u64(), Last: Hash(d.take(32)), Loc: d.i64()}
		c.index[c.accounts[i].No] = uint32(i)
	}
	for range d.count(16 + 32 + 32 + 12 + 1 + 8) {
		id := ID(d.take(16))
		h := Hold{Amount: d.i64(), Share: d.i64(), Until: d.i64(), UTCms: d.i64(), Narration: Hash(d.take(32)),
			Payer: d.u32(), Payee: d.u32(), Code: d.u32(), Safety: d.take(1)[0], Digest: Short(d.take(8))}
		if int(h.Payer) >= n || int(h.Payee) >= n {
			d.bad = true
			break
		}
		c.holds[id] = h
		c.txns[id] = Tx{Digest: h.Digest, State: Held}
		heap.Push(&c.due, deadline{h.Until, id})
	}
	for range d.count(44) {
		k := dayKey{d.u32(), d.i64()}
		c.days[k] = dayFees{d.i64(), d.u64(), d.u64(), d.u64()}
	}
	for range d.count(24) {
		id := ID(d.take(16))
		c.back[id] = d.i64()
	}
	if d.bad || len(d.b) != 0 || n < 2 || len(c.index) != n || c.accounts[issuance].No != g.IssuanceAccount || c.accounts[feeSlot].No != g.FeeAccount {
		return nil, errors.New("the snapshot is not complete")
	}
	return c, c.Check()
}

// Each calls fn for every account.
func (c *Core) Each(fn func(*Account)) {
	for i := range c.accounts {
		fn(&c.accounts[i])
	}
}

func leaves(as []Account) []Leaf {
	ls := make([]Leaf, len(as))
	for i := range as {
		ls[i] = Leaf{as[i].No, as[i].Position, as[i].Last}
	}
	return ls
}
