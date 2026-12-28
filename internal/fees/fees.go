// Package fees is the fee server: it reads a copy of the log and calculates the
// exact fees of a past day. It never decides a payment and never writes.
package fees

import (
	"encoding/json"
	"errors"
	"slices"

	. "corebank/internal/format"
	"corebank/internal/store"
)

// Calculate gives one unsigned fee order for every account that owes fees for
// the day and was not charged yet. Two servers with the same log give exactly
// the same orders.
func Calculate(path string, day int64) (*Genesis, []SignedOrder, error) {
	var g *Genesis
	zones := map[AccountNo]uint32{}
	type sum struct {
		amount             int64
		first, last, count uint64
	}
	sums := map[AccountNo]*sum{}
	var opening Order
	_, err := store.Read(path, store.Cursor{}, func(b *store.Batch) error {
		for i := range b.Records {
			r := &b.Records[i]
			switch r.Type {
			case store.RecGenesis:
				g = new(Genesis)
				if err := json.Unmarshal(r.Data, g); err != nil {
					return err
				}
			case store.RecOrder:
				s, err := DecodeSignedOrder(r.Data)
				if err != nil {
					return err
				}
				if s.Op == OpFee && s.Day == day {
					delete(sums, s.Account)
				}
				opening = s.Order
			case store.RecEntry:
				_, raw, err := r.Entry()
				if err != nil {
					return err
				}
				e, _, err := DecodeEntry(raw)
				if err != nil {
					return err
				}
				if e.Code == CodeOpened {
					zones[e.Account] = opening.Zone
				}
				if e.FeeReserved == 0 || DayOf(e.UTCms) != day {
					continue
				}
				s := sums[e.Account]
				if s == nil {
					s = &sum{first: e.Position}
					sums[e.Account] = s
				}
				s.last = e.Position
				s.count++
				s.amount += g.Fees.Fee(zones[e.Account], zones[e.Corresponding]) / 2
			}
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	if g == nil {
		return nil, nil, errors.New("the log is empty")
	}
	out := make([]SignedOrder, 0, len(sums))
	for a, s := range sums {
		out = append(out, SignedOrder{Order: Order{Op: OpFee, Role: RoleFeeServers, Safety: Standard,
			Instance: g.Instance, Txn: FeeTxn(g.Instance, a, day), Account: a, Payee: g.FeeAccount,
			Amount: s.amount, Code: CodeDailyFee, Day: day, First: s.first, Last: s.last, Count: s.count}})
	}
	slices.SortFunc(out, func(x, y SignedOrder) int {
		if x.Account < y.Account {
			return -1
		}
		return 1
	})
	return g, out, nil
}
