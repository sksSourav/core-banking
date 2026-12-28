package e2e

import (
	"context"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
	"time"

	. "corebank/internal/format"
	"corebank/internal/ledger"
	"corebank/internal/node"
)

func (w *world) files(folder string) []string {
	all, _ := filepath.Glob(filepath.Join(w.dir, folder, "*"))
	return all
}

// Two days of payments and holds with many small files, snapshots, clean stops,
// crashes, and lost or damaged helper files. Every order ever sent is asked
// again at the end and must give its first receipt.
func TestLongRun(t *testing.T) {
	w := start(t)
	w.n.Close()
	w.opt.SegmentSize = 64 << 10
	w.opt.SnapshotEvery = time.Nanosecond
	w.open()
	r := rand.New(rand.NewPCG(5, 6))
	var people []who
	for i := range 10 {
		people = append(people, w.person(uint32(i%3), 10_000*Micros))
	}
	type sent struct {
		o SignedOrder
		r *Receipt
	}
	var all []sent
	open := map[ID][2]who{}
	var paid []SignedOrder
	who2 := map[AccountNo]who{}
	for _, p := range people {
		who2[p.no] = p
	}
	finish := func(p who, op Op, id ID) SignedOrder {
		o := SignedOrder{Order: w.base(op)}
		o.Txn, o.Account = id, p.no
		o.Sign(0, p.key)
		return o
	}
	send := func(o SignedOrder) { all = append(all, sent{o, w.must(o)}) }
	corrected, quick := 0, 0
	for round := range 30 {
		for range 60 {
			w.clock.Add(r.Int64N(100_000))
			a, b := people[r.IntN(10)], people[r.IntN(10)]
			if a.no == b.no {
				continue
			}
			o := w.pay(a, b, Micros)
			if r.IntN(4) == 0 {
				o.Op, o.HoldUntil = OpHold, w.clock.Load()+MaxHoldFor(r)
				o.Sign(0, a.key)
				open[o.Txn] = [2]who{a, b}
			} else {
				paid = append(paid, o)
			}
			send(o)
			if r.IntN(3) == 0 {
				for id, p := range open {
					op, by := OpCommit, p[0]
					if r.IntN(3) == 0 {
						op, by = OpRelease, p[1]
					}
					f := finish(by, op, id)
					delete(open, id)
					if rc, err := w.n.Submit(context.Background(), &f); err == nil {
						all = append(all, sent{f, rc})
					} else if err != ledger.ErrNoHold {
						t.Fatal(err)
					}
					break
				}
			}
		}
		// Send money back for the oldest payment that was not corrected yet.
		p := paid[corrected]
		c := w.pay(who2[p.Payee], who2[p.Account], p.Amount)
		c.Code, c.Related = CodeCorrection, p.Txn
		c.Sign(0, who2[p.Payee].key)
		send(c)
		corrected++
		again := w.pay(who2[p.Payee], who2[p.Account], 1)
		again.Code, again.Related = CodeCorrection, p.Txn
		again.Sign(0, who2[p.Payee].key)
		if _, err := w.n.Submit(context.Background(), &again); err != ledger.ErrCorrection {
			t.Fatal("money was sent back twice:", err)
		}
		// An old number with a new order.
		old := w.pay(people[0], people[1], Micros)
		old.Txn = paid[0].Txn
		old.Sign(0, people[0].key)
		if _, err := w.n.Submit(context.Background(), &old); err != ledger.ErrReused {
			t.Fatal("an old number was used again:", err)
		}

		if round%3 == 0 {
			w.n.Kill()
		} else {
			w.n.Close()
		}
		full := false
		switch round % 6 {
		case 1:
			os.RemoveAll(filepath.Join(w.dir, "index"))
		case 2:
			os.RemoveAll(filepath.Join(w.dir, "snapshots"))
		case 3:
			for _, f := range w.files("snapshots") { // damaged: all of them
				b, _ := os.ReadFile(f)
				b[len(b)/2] ^= 1
				os.WriteFile(f, b, 0o600)
			}
		case 4:
			full = true
		}
		w.opt.Full = full
		w.open()
		if w.n.StartedAt.FromSnapshot {
			quick++
		}
		w.n.View(func(c *ledger.Core) {
			if err := c.Check(); err != nil {
				t.Error(err)
			}
			if c.Remembered() > 200 {
				t.Error("old numbers stay in memory:", c.Remembered())
			}
		})
	}
	if quick < 10 {
		t.Error("snapshots were hardly used:", quick)
	}
	states := map[string]int{}
	for i, s := range all {
		r, err := w.n.Submit(context.Background(), &s.o)
		if err != nil {
			t.Fatal(i, s.o.Op, s.r.State, err)
		}
		states[r.State]++
		if s.o.Op != OpHold && (r.Entries != s.r.Entries || r.UTCms != s.r.UTCms || r.State != s.r.State || r.Sig != s.r.Sig) {
			t.Fatalf("order %d (operation %d) got another receipt:\n%+v\n%+v", i, s.o.Op, s.r, r)
		}
	}
	for _, s := range []State{Done, Released, Expired} {
		if states[s.String()] == 0 {
			t.Error("no order ended as", s)
		}
	}
	total := 0
	for _, p := range people { // every statement goes back to the first entry
		for from := int64(0); ; {
			lines, next, err := w.n.Statement(p.no, from, 50)
			if err != nil {
				t.Fatal(err)
			}
			total += len(lines)
			if next == 0 {
				if last := lines[len(lines)-1]; last.Position != 1 || last.Code != CodeOpened {
					t.Error("the statement does not begin at the opening")
				}
				break
			}
			from = next
		}
		if _, _, err := w.n.Statement(people[0].no, 12345, 1); err != node.ErrPlace {
			t.Error("a wrong place was accepted:", err)
		}
	}
	if n := len(w.files("ledger")); n < 5 {
		t.Error("only", n, "ledger files")
	}
	w.n.Close()
	rep := w.audit(w.dir, nil)
	if !rep.OK {
		t.Fatalf("%+v", rep.Findings)
	}
	t.Logf("%d orders, %v, %d ledger files, %d index files, %d quick starts, %d entries", len(all), states, len(w.files("ledger")), len(w.files("index")), quick, rep.Entries)
}

// MaxHoldFor gives a random time from a minute to a day.
func MaxHoldFor(r *rand.Rand) int64 {
	if r.IntN(2) == 0 {
		return 60_000 + r.Int64N(600_000)
	}
	return r.Int64N(DayMs-1) + 1
}
