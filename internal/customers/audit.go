package customers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"

	. "corebank/internal/format"
	"corebank/internal/store"
)

// Report is the result of comparing the customer ledger with the core.
type Report struct {
	OK       bool     `json:"ok"`
	Lines    int      `json:"lines"`
	Accounts int      `json:"accounts"` // with a customer
	Unlinked int      `json:"unlinked"` // accounts in the core without a customer; allowed
	Waiting  int      `json:"waiting"`  // marks that are not in the core yet
	Findings []string `json:"findings"`
}

type coreMark struct {
	account AccountNo
	code    uint32
	used    bool
}

// Audit checks the chain of the customer ledger and compares every line with its
// mark in the core. It needs a copy of the core's ledger folder. It prints no
// names, because it does not open the file with names.
func Audit(dir, coreLedger string) (*Report, error) {
	u := url.URL{Scheme: "file", Opaque: (&url.URL{Path: filepath.ToSlash(LedgerPath(dir))}).EscapedPath(), RawQuery: "mode=ro&_pragma=busy_timeout(5000)"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	defer db.Close()
	r := &Report{Findings: []string{}}
	bad := func(format string, args ...any) { r.Findings = append(r.Findings, fmt.Sprintf(format, args...)) }

	type line struct {
		Line
		mark  Hash
		state string
	}
	var lines []line
	var instance []byte
	if err := db.QueryRow(`SELECT instance FROM system`).Scan(&instance); err != nil {
		return nil, err
	}
	marks := map[Hash]*coreMark{}
	open := 0
	at := store.Cursor{}
	read := func(late bool) error {
		_, err := store.Read(coreLedger, at, func(b *store.Batch) error {
			at = b.End
			for i := range b.Records {
				x := &b.Records[i]
				if x.Type == store.RecGenesis {
					var g Genesis
					if err := json.Unmarshal(x.Data, &g); err != nil {
						return err
					}
					if string(g.Instance[:]) != string(instance) {
						return errors.New("the two ledgers belong to different systems")
					}
				}
				if x.Type != store.RecEntry {
					continue
				}
				_, raw, err := x.Entry()
				if err != nil {
					return err
				}
				e, _, err := DecodeEntry(raw)
				if err != nil {
					return err
				}
				if e.Code == CodeOpened {
					open++
				}
				if MarkCodes[e.Code] {
					if marks[e.Narration] != nil {
						bad("the core has a mark twice")
					}
					marks[e.Narration] = &coreMark{account: e.Account, code: e.Code, used: late}
				}
			}
			return nil
		})
		return err
	}
	// Both ledgers may be in use. So the core is read before the lines, and its new
	// part once more after them.
	if err := read(false); err != nil {
		return nil, err
	}

	t, err := db.Begin() // one moment for everything that is read below
	if err != nil {
		return nil, err
	}
	defer t.Rollback()
	rows, err := t.Query(`SELECT e.position, account_no, customer_id, utc_ms, transaction_code, narration_hash, previous_hash, entry_hash,
		coalesce(salt, x''), coalesce(detail, ''), coalesce(state, '')
		FROM customer_entry e LEFT JOIN mark m USING (position) LEFT JOIN order_out o ON o.transaction_no = m.transaction_no ORDER BY e.position`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var last Line
	var lastHash Hash
	owner := map[AccountNo]ID{}
	rights := map[ID]string{} // who may act, as the last line of each customer says
	for rows.Next() {
		var l line
		var no, detail string
		var customer, narration, previous, hash, salt []byte
		if err := rows.Scan(&l.Position, &no, &customer, &l.UTCms, &l.Code, &narration, &previous, &hash, &salt, &detail, &l.state); err != nil {
			return nil, err
		}
		if len(customer) != 16 || len(narration) != 32 || len(previous) != 32 || len(hash) != 32 {
			bad("line %d cannot be read", l.Position)
			continue
		}
		l.Customer, l.Narration, l.Previous = ID(customer), Hash(narration), Hash(previous)
		if l.Account, err = ParseAccountNo(no); err != nil {
			bad("line %d has a wrong account number", l.Position)
		}
		h := l.Hash()
		if l.Position != last.Position+1 || l.Previous != lastHash || l.UTCms < last.UTCms || h != Hash(hash) {
			bad("line %d does not follow from the line before it, or was changed", l.Position)
		}
		if detailHash(salt, detail) != l.Narration {
			bad("the detail of line %d was changed", l.Position)
		}
		if l.Code == CodeLinked {
			if _, twice := owner[l.Account]; twice {
				bad("line %d links an account a second time", l.Position)
			}
			owner[l.Account] = l.Customer
		} else if owner[l.Account] != l.Customer {
			bad("line %d is about an account of another customer", l.Position)
		}
		rights[l.Customer] = detail
		l.mark = markHash(salt, h)
		last, lastHash = l.Line, h
		lines = append(lines, l)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for id, said := range rights {
		who, err := mayActNow(t, id)
		if err != nil {
			return nil, err
		}
		if detailOf(who) != said {
			bad("the people who may act for customer %s are not those in the ledger", id)
		}
	}
	t.Rollback()

	// What the core got in the meantime.
	if err := read(true); err != nil {
		return nil, err
	}
	for _, l := range lines {
		m := marks[l.mark]
		switch {
		case m == nil && l.state == "waiting":
			r.Waiting++
		case m == nil:
			bad("line %d has no mark in the core", l.Position)
		case m.account != l.Account || m.code != l.Code:
			bad("the mark of line %d is in another account or has another code", l.Position)
			m.used = true
		default:
			m.used = true
		}
	}
	extra := 0
	for _, m := range marks {
		if !m.used {
			extra++
		}
	}
	if extra > 0 {
		bad("marks in the core without a line in the customer ledger: %d", extra)
	}
	r.Lines, r.Accounts, r.Unlinked = len(lines), len(owner), open-len(owner)
	r.OK = len(r.Findings) == 0
	return r, nil
}
