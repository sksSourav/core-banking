package format

import (
	"errors"
	"math"
)

// Genesis is the first record of the log. It fixes the currency, the keys and
// the fee table of one system.
type Genesis struct {
	Format        int     `json:"format"`
	Instance      ID      `json:"instance"`
	Currency      string  `json:"currency"`
	CreatedUTCms  int64   `json:"created_utc_ms"`
	OperatorKey   Hash    `json:"operator_key"`
	CourtKey      Hash    `json:"court_key"`
	IssuerKeys    [2]Hash `json:"issuer_keys"`
	FeeServerKeys [2]Hash `json:"fee_server_keys"`
	// CustomerKey belongs to the customer layer. It can only leave marks. Without
	// it, the core accepts no marks.
	CustomerKey      Hash      `json:"customer_key,omitzero"`
	YearlyIssueLimit int64     `json:"yearly_issue_limit"`
	IssuanceAccount  AccountNo `json:"issuance_account"`
	FeeAccount       AccountNo `json:"fee_account"`
	Fees             FeeTable  `json:"fee_table"`
}

// FeeTable is the public cost table. All amounts are millionths of a unit.
type FeeTable struct {
	Version uint32    `json:"version"`
	Maximum int64     `json:"maximum"` // for both sides together
	Shared  int64     `json:"shared"`  // part of far payments' cost above the maximum
	Zones   []string  `json:"zones"`
	Km      [][]int64 `json:"km"` // distance between zones
	Bands   []Band    `json:"bands"`
}

// Band is the standard cost up to one distance.
type Band struct {
	MaxKm      int64 `json:"max_km"`
	Latency    int64 `json:"latency"`
	Processing int64 `json:"processing"`
	Energy     int64 `json:"energy"`
	Staff      int64 `json:"staff"`
}

// Fee is the exact fee for both sides together, always an even number.
func (f *FeeTable) Fee(a, b uint32) int64 {
	km := f.Km[a][b]
	for _, band := range f.Bands {
		if km <= band.MaxKm {
			t := band.Latency + band.Processing + band.Energy + band.Staff + f.Shared
			t += t % 2
			return min(t, f.Maximum)
		}
	}
	return f.Maximum
}

// Share is the maximum fee of one side; the core reserves it for each payment.
func (f *FeeTable) Share() int64 { return f.Maximum / 2 }

// Check refuses settings the core could not work with.
func (g *Genesis) Check() error {
	f := &g.Fees
	switch {
	case g.Format != 1:
		return errors.New("unknown genesis format")
	case g.Currency == "" || g.Instance.IsZero():
		return errors.New("currency and instance are required")
	case !g.IssuanceAccount.Valid() || !g.FeeAccount.Valid() || g.IssuanceAccount == g.FeeAccount:
		return errors.New("bad system accounts")
	case g.IssuerKeys[0] == g.IssuerKeys[1] || g.FeeServerKeys[0] == g.FeeServerKeys[1]:
		return errors.New("two-key roles need two different keys")
	case g.YearlyIssueLimit <= 0 || g.YearlyIssueLimit > math.MaxInt64/1000:
		return errors.New("bad yearly issue limit")
	case f.Maximum < 2 || f.Maximum%2 != 0 || f.Maximum > Micros:
		return errors.New("the maximum fee must be even and between 2 millionths and one unit")
	case f.Version == 0 || f.Shared < 0 || len(f.Zones) == 0 || len(f.Km) != len(f.Zones):
		return errors.New("bad fee table")
	}
	last := int64(-1)
	for _, b := range f.Bands {
		if b.MaxKm <= last || min(b.Latency, b.Processing, b.Energy, b.Staff) < 0 ||
			max(b.Latency, b.Processing, b.Energy, b.Staff) > Micros ||
			b.Latency+b.Processing+b.Energy+b.Staff+f.Shared < 1 {
			return errors.New("bad fee band")
		}
		last = b.MaxKm
	}
	for i, row := range f.Km {
		if len(row) != len(f.Zones) {
			return errors.New("bad distance table")
		}
		for j := range row {
			if row[j] < 0 || row[j] != f.Km[j][i] {
				return errors.New("distances must be the same in both directions")
			}
		}
	}
	return nil
}
