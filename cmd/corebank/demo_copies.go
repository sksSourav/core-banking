package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"corebank/internal/audit"
	"corebank/internal/copies"
	. "corebank/internal/format"
	"corebank/internal/ledger"
	"corebank/internal/node"
	"corebank/internal/store"
)

// cmdDemoCopies starts five servers in one program, lets them crash one after
// the other, and shows what happens to the payments.
func cmdDemoCopies(args []string) error {
	f := set("demo-copies")
	if err := parse(f, args); err != nil {
		return err
	}
	const servers = 5
	dir, err := os.MkdirTemp("", "corebank-demo-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	now := func() int64 { return time.Now().UnixMilli() }
	g, err := node.Init(dir, "TEST", node.DefaultFees(), 1_000_000*Micros, now())
	if err != nil {
		return err
	}
	hosts, err := startCopies(dir, g, servers, node.Options{})
	if err != nil {
		return err
	}
	defer func() {
		for _, h := range hosts {
			if h != nil {
				h.Close()
			}
		}
	}()
	// send does what a phone does: the same signed order goes to one server
	// after another until one of them gives a receipt.
	send := func(o SignedOrder, patience time.Duration) (*Receipt, error) {
		err := errors.New("no server is running")
		for end := time.Now().Add(patience); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			for _, h := range hosts {
				if h == nil {
					continue
				}
				var r *Receipt
				if r, err = h.Node().Submit(context.Background(), &o); err == nil {
					return r, nil
				}
				var e *ledger.Error
				if errors.As(err, &e) && e.Code != "no_leader" && e.Code != "unknown_outcome" && e.Code != "stopped" {
					return nil, err
				}
			}
		}
		return nil, err
	}
	const patience = 20 * time.Second
	open := func() (p person, err error) {
		if _, p.key, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return p, err
		}
		r, err := send(OpenOrder(g.Instance, p.key, 0, now()), patience)
		if err == nil {
			p.no = r.Account
		}
		return p, err
	}
	fmt.Println("1. Five servers start. Each has its own folder and its own key.")
	anna, err := open()
	if err != nil {
		return err
	}
	ravi, err := open()
	if err != nil {
		return err
	}
	lead, _, err := leaderOf(hosts)
	if err != nil {
		return err
	}
	fmt.Printf("   They chose server %d as the leader.\n\n", lead)
	m := SignedOrder{Order: Order{Op: OpIssue, Role: RoleIssuers, Safety: Standard, Instance: g.Instance, Txn: NewID(now()),
		Payee: anna.no, Amount: 100 * Micros, Code: CodeIssue, ValidUntil: now() + 60_000}}
	for i, name := range []string{"issuer1", "issuer2"} {
		k, err := node.LoadKey(node.KeyPath(dir, name))
		if err != nil {
			return err
		}
		m.Sign(i, k)
	}
	if _, err := send(m, patience); err != nil {
		return err
	}
	pay := func() SignedOrder {
		o := SignedOrder{Order: Order{Op: OpPay, Safety: Standard, Instance: g.Instance, Txn: NewID(now()), Account: anna.no,
			Payee: ravi.no, Amount: 10 * Micros, Code: CodePayment, ValidUntil: now() + 300_000}}
		o.Sign(0, anna.key)
		return o
	}
	var receipts []Receipt
	timed := func() error {
		t := time.Now()
		r, err := send(pay(), patience)
		if err != nil {
			return err
		}
		receipts = append(receipts, *r)
		fmt.Printf("   Anna pays Ravi 10. Receipt after %s.\n", time.Since(t).Round(10*time.Microsecond))
		return nil
	}
	fmt.Println("2. A normal day. A receipt means that at least three servers have saved the payment.")
	if err := timed(); err != nil {
		return err
	}
	for i := 3; i <= 4; i++ {
		if lead, _, err = leaderOf(hosts); err != nil {
			return err
		}
		fmt.Printf("\n%d. The leader, server %d, crashes. %d servers are left.\n", i, lead, servers-i+2)
		hosts[lead-1].Kill()
		hosts[lead-1] = nil
		if err := timed(); err != nil {
			return err
		}
		if lead, _, err = leaderOf(hosts); err != nil {
			return err
		}
		fmt.Printf("   Server %d leads now.\n", lead)
	}
	if lead, _, err = leaderOf(hosts); err != nil {
		return err
	}
	fmt.Printf("\n5. Server %d crashes too. Two servers are not enough.\n", lead)
	hosts[lead-1].Kill()
	hosts[lead-1] = nil
	waiting := pay()
	if _, err := send(waiting, 3*time.Second); err == nil {
		return errors.New("two servers accepted a payment")
	}
	fmt.Println("   Anna tries to pay for three seconds and gets no receipt. Nobody loses money, but this shard stops.")

	fmt.Println("\n6. The three servers come back.")
	for i := range hosts {
		if hosts[i] == nil {
			h, err := openCopies(dir, i, 1, node.Options{})
			if err != nil {
				return err
			}
			hosts[i] = h[0]
		}
	}
	r, err := send(waiting, patience)
	if err != nil {
		return err
	}
	receipts = append(receipts, *r)
	fmt.Println("   Anna's phone sends the same order again. It is paid once.")

	_, n, err := leaderOf(hosts)
	if err != nil {
		return err
	}
	for end := time.Now().Add(patience); ; time.Sleep(10 * time.Millisecond) {
		done := true
		for _, c := range n.Status().Copies {
			done = done && c.Seen && c.Behind == 0
		}
		if done {
			break
		}
		if time.Now().After(end) {
			return errors.New("the servers did not catch up")
		}
	}
	seq := n.Status().Commit
	for i := range hosts {
		hosts[i].Close()
		hosts[i] = nil
	}
	fmt.Println("\n7. All servers stop. We compare their ledgers and audit one of them.")
	var first []byte
	for i := range servers {
		h := sha256.New()
		if _, err := store.Read(node.LogPath(copies.Folder(dir, i+1)), store.Cursor{}, func(b *store.Batch) error {
			if b.Seq <= seq {
				h.Write(b.Hash[:])
			}
			return nil
		}); err != nil {
			return err
		}
		sum := h.Sum(nil)
		if first == nil {
			first = sum
		}
		if !bytes.Equal(sum, first) {
			return fmt.Errorf("server %d has a different ledger", i+1)
		}
		fmt.Printf("   Server %d  %d batches  fingerprint %x\n", i+1, seq, sum[:8])
	}
	one := copies.Folder(dir, 1)
	cps, err := readCheckpointFile(node.CheckpointPath(one))
	if err != nil {
		return err
	}
	rep, err := audit.Run(audit.Input{Log: filepath.Join(one, "ledger"), Checkpoints: cps, Receipts: receipts, Now: now()})
	if err != nil {
		return err
	}
	fmt.Println()
	printReport(rep)
	if !rep.OK {
		return errFailed
	}
	return nil
}
