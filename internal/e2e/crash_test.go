//go:build unix

package e2e

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"corebank/internal/audit"
	"corebank/internal/client"
	. "corebank/internal/format"
	"corebank/internal/ledger"
	"corebank/internal/node"
)

// TestKill runs the real program, kills it with SIGKILL while payments run,
// and does this many times. Every payment that got a receipt must be there.
// A power cut is harsher: it also loses what the disk had not saved.
func TestKill(t *testing.T) {
	rounds := 25
	if testing.Short() {
		rounds = 3
	}
	dir := t.TempDir()
	exe := filepath.Join(dir, "corebank")
	if out, err := exec.Command("go", "build", "-o", exe, "corebank/cmd/corebank").CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	data := filepath.Join(dir, "data")
	run := func() (*exec.Cmd, *client.Client) {
		cmd := exec.Command(exe, "serve", "-demo", "-data", data, "-addr", addr, "-checkpoint", "50ms", "-snapshot", "20ms", "-file-size", "200000")
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		for range 200 {
			if c, err := client.Dial("http://" + addr); err == nil {
				return cmd, c
			}
			time.Sleep(20 * time.Millisecond)
		}
		cmd.Process.Kill()
		t.Fatal("the server did not start")
		return nil, nil
	}
	cmd, c := run()
	people := make([]who, 8)
	k1, _ := node.LoadKey(node.KeyPath(data, "issuer1"))
	k2, _ := node.LoadKey(node.KeyPath(data, "issuer2"))
	send := func(o SignedOrder) *Receipt {
		r, err := c.Send(&o)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for i := range people {
		_, k, _ := ed25519.GenerateKey(rand.Reader)
		o := SignedOrder{Order: Order{Op: OpOpen, Instance: c.G.Instance, Txn: NewID(c.Now()), PublicKey: node.Public(k), ValidUntil: c.Now() + 60_000}}
		o.Sign(0, k)
		people[i] = who{k, send(o).Account}
		m := SignedOrder{Order: Order{Op: OpIssue, Role: RoleIssuers, Safety: Standard, Instance: c.G.Instance, Txn: NewID(c.Now()),
			Payee: people[i].no, Amount: 1000 * Micros, Code: CodeIssue, ValidUntil: c.Now() + 60_000}}
		m.Sign(0, k1)
		m.Sign(1, k2)
		send(m)
	}
	var mu sync.Mutex
	var confirmed []Receipt
	var unsure []SignedOrder
	for round := range rounds {
		var wg sync.WaitGroup
		for g := range 16 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := g; ; i++ {
					a, b := people[i%8], people[(i+1+g%7)%8]
					o := SignedOrder{Order: Order{Op: OpPay, Safety: Standard, Instance: c.G.Instance, Txn: NewID(c.Now()), Account: a.no,
						Payee: b.no, Amount: Micros / 1000, Code: CodePayment, ValidUntil: c.Now() + 600_000}}
					o.Sign(0, a.key)
					r, err := c.Send(&o)
					mu.Lock()
					if err != nil {
						unsure = append(unsure, o)
						mu.Unlock()
						return
					}
					confirmed = append(confirmed, *r)
					mu.Unlock()
				}
			}()
		}
		time.Sleep(time.Duration(30+round*13%120) * time.Millisecond)
		cmd.Process.Kill()
		wg.Wait()
		cmd.Wait()
		cmd, c = run()
	}
	// The sixteen phones that got no answer ask again and are answered once.
	for i := range unsure {
		confirmed = append(confirmed, *send(unsure[i]))
		confirmed = append(confirmed, *send(unsure[i]))
	}
	cmd.Process.Kill()
	cmd.Wait()

	n, err := node.Open(data, node.Options{})
	if err != nil {
		t.Fatal(err)
	}
	n.View(func(c *ledger.Core) {
		if err := c.Check(); err != nil {
			t.Error(err)
		}
		if c.Money() != 8000*Micros {
			t.Error("money was created or lost")
		}
	})
	n.Close()
	f, _ := os.Open(node.CheckpointPath(data))
	cps, _, err := node.ReadCheckpoints(f, Hash{})
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	rep, err := audit.Run(audit.Input{Log: node.LogPath(data), Checkpoints: cps, Receipts: confirmed, Now: time.Now().UnixMilli()})
	if err != nil || !rep.OK {
		t.Fatalf("%v %+v", err, rep)
	}
	t.Logf("%d kills, %d receipts, %d unanswered orders sent again, %d checkpoints", rounds, len(confirmed), len(unsure), len(cps))
}
