package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"corebank/internal/audit"
	. "corebank/internal/format"
	"corebank/internal/ledger"
	"corebank/internal/node"
)

type person struct {
	name string
	key  ed25519.PrivateKey
	no   AccountNo
}

// cmdDemo tells the whole story of the book's core with real code: only the
// clock is moved by hand, so that "tomorrow" comes at once.
func cmdDemo(args []string) error {
	f := set("demo")
	keep := f.String("keep", "", "use this new folder and keep it (default: a temporary folder)")
	if err := parse(f, args); err != nil {
		return err
	}
	dir := *keep
	if dir == "" {
		d, err := os.MkdirTemp("", "corebank-demo-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(d)
		dir = d
	}
	var clock atomic.Int64
	clock.Store(time.Now().UnixMilli())
	g, err := node.Init(dir, "TEST", node.DefaultFees(), 1_000_000*Micros, clock.Load())
	if err != nil {
		return err
	}
	n, err := node.Open(dir, node.Options{Clock: clock.Load, CheckpointEvery: time.Hour})
	if err != nil {
		return err
	}
	defer func() { n.Close() }()
	do := func(o SignedOrder) (*Receipt, error) { return n.Submit(context.Background(), &o) }
	key := func(name string) ed25519.PrivateKey {
		k, e := node.LoadKey(node.KeyPath(dir, name))
		if e != nil {
			err = e
		}
		return k
	}
	i1, i2, f1, f2 := key("issuer1"), key("issuer2"), key("fee1"), key("fee2")
	if err != nil {
		return err
	}
	order := func(p *person, op Op, to *person, amount int64) SignedOrder {
		return SignedOrder{Order: Order{Op: op, Safety: Standard, Instance: g.Instance, Txn: NewID(clock.Load()), Account: p.no,
			Payee: to.no, Amount: amount, Code: CodePayment, ValidUntil: clock.Load() + 60_000}}
	}
	finish := func(p *person, op Op, txn ID) SignedOrder {
		o := SignedOrder{Order: Order{Op: op, Instance: g.Instance, Txn: txn, Account: p.no, ValidUntil: clock.Load() + 60_000}}
		o.Sign(0, p.key)
		return o
	}
	var people []*person
	show := func() {
		for _, p := range people {
			n.View(func(c *ledger.Core) {
				a, _ := c.Account(p.no)
				fmt.Printf("     %-6s %s  balance %12s  on hold %9s  fees owed at most %s\n", p.name, p.no, Money(a.Balance), Money(a.Held), Money(a.Fees))
			})
		}
	}
	step := func(i int, s string) { fmt.Printf("\n%d. %s\n", i, s) }

	step(1, "Three people open accounts. The core sees a key and a number, never a name.")
	for i, name := range []string{"Anna", "Bakery", "Ravi"} {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		r, err := do(OpenOrder(g.Instance, k, uint32(i), clock.Load()))
		if err != nil {
			return err
		}
		people = append(people, &person{name, k, r.Account})
	}
	anna, bakery, ravi := people[0], people[1], people[2]

	step(2, "New money: 100 for everyone equally, signed by two issuers.")
	for _, p := range people {
		o := SignedOrder{Order: Order{Op: OpIssue, Role: RoleIssuers, Safety: Standard, Instance: g.Instance, Txn: NewID(clock.Load()),
			Payee: p.no, Amount: 100 * Micros, Code: CodeIssue, ValidUntil: clock.Load() + 60_000}}
		o.Sign(0, i1)
		o.Sign(1, i2)
		if _, err := do(o); err != nil {
			return err
		}
	}
	show()

	step(3, "Anna pays the bakery 25. One debit, one credit.")
	pay := order(anna, OpPay, bakery, 25*Micros)
	pay.Sign(0, anna.key)
	r1, err := do(pay)
	if err != nil {
		return err
	}
	r2, err := do(pay)
	if err != nil {
		return err
	}
	fmt.Printf("     The phone sends it twice by mistake. Same receipt, paid once: %v\n", *r1 == *r2)
	show()

	step(4, "Refused, and nothing changes:")
	poor := order(anna, OpPay, ravi, 5000*Micros)
	poor.Sign(0, anna.key)
	_, e1 := do(poor)
	thief := order(anna, OpPay, ravi, 10*Micros)
	thief.Sign(0, ravi.key)
	_, e2 := do(thief)
	fmt.Printf("     Anna tries to spend too much: %v\n     Ravi signs a payment from Anna's account: %v\n", e1, e2)

	step(5, "Anna reserves 30 for Ravi, then completes it. A second hold runs out by itself.")
	h := order(anna, OpHold, ravi, 30*Micros)
	h.HoldUntil = clock.Load() + 30_000
	h.Sign(0, anna.key)
	h2 := order(anna, OpHold, ravi, 10*Micros)
	h2.HoldUntil = clock.Load() + 30_000
	h2.Sign(0, anna.key)
	for _, o := range []SignedOrder{h, h2} {
		if _, err := do(o); err != nil {
			return err
		}
	}
	show()
	if _, err := do(finish(anna, OpCommit, h.Txn)); err != nil {
		return err
	}
	clock.Add(31_000)
	_, late := do(finish(anna, OpCommit, h2.Txn))
	fmt.Printf("     30 seconds later, completing the second hold: %v\n", late)
	show()

	step(6, "The bakery sends 5 back. The correction points to the original payment; both stay forever.")
	back := order(bakery, OpPay, anna, 5*Micros)
	back.Code, back.Related = CodeCorrection, pay.Txn
	back.Sign(0, bakery.key)
	if _, err := do(back); err != nil {
		return err
	}
	show()

	step(7, "Next day: two fee servers calculate the exact fees on their own and must agree.")
	day := DayOf(clock.Load())
	clock.Store((day+1)*DayMs + 60_000)
	l1, total, err := feeOrders(dir, day, f1)
	if err != nil {
		return err
	}
	l2, _, err := feeOrders(dir, day, f2)
	if err != nil {
		return err
	}
	for i := range l1 {
		if l1[i].Order != l2[i].Order {
			return fmt.Errorf("the fee servers differ")
		}
		l1[i].Sigs[1] = l2[i].Sigs[1]
		if _, err := do(l1[i]); err != nil {
			return err
		}
		fmt.Printf("     account %s: %d payments, fee %s\n", l1[i].Account, l1[i].Count, Money(l1[i].Amount))
	}
	fmt.Printf("     All fees together: %s\n", Money(total))
	show()

	step(8, "The audit program checks every entry.")
	n.Close()
	witnessed, err := readCheckpointFile(node.CheckpointPath(dir))
	if err != nil {
		return err
	}
	in := audit.Input{Log: node.LogPath(dir), Checkpoints: witnessed, Witnessed: witnessed, Receipts: []Receipt{*r1}, Now: clock.Load()}
	rep, err := audit.Run(in)
	if err != nil {
		return err
	}
	printReport(rep)
	if !rep.OK {
		return errFailed
	}

	step(9, "Someone changes one byte of an old entry on the disk, in a copy of the ledger.")
	bad, err := os.MkdirTemp("", "corebank-changed-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(bad)
	if err := os.CopyFS(bad, os.DirFS(node.LogPath(dir))); err != nil {
		return err
	}
	files, err := filepath.Glob(filepath.Join(bad, "*.ledger"))
	if err != nil || len(files) == 0 {
		return fmt.Errorf("no ledger file to change: %v", err)
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		return err
	}
	b[len(b)/2] ^= 1
	if err := os.WriteFile(files[0], b, 0o600); err != nil {
		return err
	}
	in.Log = bad
	if rep, err = audit.Run(in); err != nil {
		return err
	}
	printReport(rep)
	if rep.OK {
		return errFailed
	}
	if *keep != "" {
		fmt.Println("\nThe folder is", dir)
	}
	return nil
}
