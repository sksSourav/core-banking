package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"corebank/internal/api"
	"corebank/internal/audit"
	"corebank/internal/client"
	"corebank/internal/copies"
	. "corebank/internal/format"
	"corebank/internal/ledger"
	"corebank/internal/node"
	"corebank/internal/store"
)

type bench struct {
	dir  string
	g    *Genesis
	keys []ed25519.PrivateKey
	nos  []AccountNo

	state []byte // the ledger after filling, for the tests of the core alone
}

func row(name string, n int, d time.Duration) {
	fmt.Printf("%-52s %12.0f per second\n", name, float64(n)/d.Seconds())
}

// cmdBench measures; nothing here is an estimate.
func cmdBench(args []string) error {
	f := set("bench")
	n := f.Int("n", 200_000, "payments per test")
	accounts := f.Int("accounts", 10_000, "accounts")
	parallel := f.Int("parallel", 2000, "payments waiting at the same time")
	servers := f.Int("copies", 1, "measure this many servers instead, all on this computer")
	delay := f.Duration("delay", 0, "with -copies: pretend that a question to another server and its answer take this long")
	where := f.String("dir", "", "folder on the disk to test (default: temporary folder)")
	if err := parse(f, args); err != nil {
		return err
	}
	if *n < 1000 || *accounts < 10 || *parallel < 1 {
		return fmt.Errorf("use at least 1000 payments, 10 accounts and 1 parallel payment")
	}
	dir, err := os.MkdirTemp(*where, "corebank-bench-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	fmt.Printf("%s, %s\n%d payments between %d accounts\n\n", machine(), runtime.Version(), *n, *accounts)

	b := &bench{dir: filepath.Join(dir, "a")}
	if b.g, err = node.Init(b.dir, "TEST", node.DefaultFees(), 1_000_000_000*Micros, time.Now().UnixMilli()); err != nil {
		return err
	}
	if *servers > 1 {
		return b.copies(*servers, *n, *accounts, *parallel, *delay)
	}
	nd, err := node.Open(b.dir, node.Options{})
	if err != nil {
		return err
	}
	err = b.fill(nd, *accounts)
	nd.Close()
	if err != nil {
		return err
	}
	pays := b.payments(*n, false)

	// 1. The core alone, on one processor core.
	if err := b.core("Ledger core in memory, 1 core", pays, false); err != nil {
		return err
	}
	if err := b.core("The same, everyone pays one shop", b.payments(*n, true), false); err != nil {
		return err
	}
	// 2. With the permanent log.
	if err := b.core("Core and permanent log, saved to disk", pays, true); err != nil {
		return err
	}
	// 3. Signatures.
	msg := pays[0].Encode()
	pub := node.Public(b.keys[0])
	sig := ed25519.Sign(b.keys[0], msg[:])
	t := time.Now()
	const checks = 5000
	for range checks {
		ed25519.Verify(pub[:], msg[:], sig)
	}
	row("Signature checks, 1 core", checks, time.Since(t))

	// 4. The complete server without the network.
	if nd, err = node.Open(b.dir, node.Options{}); err != nil {
		return err
	}
	cpu0 := cpuTime()
	d, lat, err := b.run(len(pays), *parallel, func(i int) error { _, err := nd.Submit(context.Background(), &pays[i]); return err })
	if err != nil {
		return err
	}
	cpu := cpuTime() - cpu0
	row("Complete server, signatures and disk, all cores", len(pays), d)
	fmt.Printf("%-52s %12s typical, %s for the slowest 1%%\n", "   waiting time", percentile(lat, .5).Round(100*time.Microsecond), percentile(lat, .99).Round(100*time.Microsecond))
	if cpu > 0 {
		fmt.Printf("%-52s %12.0f microseconds\n", "   processor time per payment", float64(cpu.Microseconds())/float64(len(pays)))
	}
	one := b.payments(200, false)
	_, lat, err = b.run(len(one), 1, func(i int) error { _, err := nd.Submit(context.Background(), &one[i]); return err })
	if err != nil {
		return err
	}
	fmt.Printf("%-52s %12s typical\n", "   waiting time of one payment on an idle server", percentile(lat, .5).Round(10*time.Microsecond))

	// 5. Through HTTP, client on the same computer.
	web := b.payments(min(*n, 100_000), false)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	people, _ := (&api.Server{N: func() *node.Node { return nd }}).Handlers()
	srv := &http.Server{Handler: people}
	go srv.Serve(ln)
	c, err := client.Dial("http://" + ln.Addr().String())
	if err != nil {
		return err
	}
	conns := min(*parallel, 256)
	c.HTTP = &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: conns, MaxConnsPerHost: conns}}
	d, _, err = b.run(len(web), conns, func(i int) error { _, err := c.Send(&web[i]); return err })
	if err != nil {
		return err
	}
	row("Over HTTP, client on the same computer", len(web), d)
	srv.Close()
	nd.Close()

	// 6. Starting again: from the snapshot, and by reading everything.
	fmt.Println()
	t = time.Now()
	if nd, err = node.Open(b.dir, node.Options{}); err != nil {
		return err
	}
	fmt.Printf("%-52s %12s\n", "Restart from a snapshot", time.Since(t).Round(time.Millisecond))
	nd.Close()
	t = time.Now()
	if nd, err = node.Open(b.dir, node.Options{Full: true}); err != nil {
		return err
	}
	d = time.Since(t)
	var entries uint64
	nd.View(func(c *ledger.Core) { entries = c.Entries() })
	nd.Close()
	row("Full restart: entries replayed and compared", int(entries), d)
	t = time.Now()
	rep, err := audit.Run(audit.Input{Log: node.LogPath(b.dir), Now: time.Now().UnixMilli()})
	if err != nil {
		return err
	}
	row("Audit: entries checked, with every signature", int(rep.Entries), time.Since(t))
	fmt.Printf("%-52s %12.0f bytes\n", "Log size per payment", float64(rep.Size)/float64(rep.Orders))
	if !rep.OK {
		printReport(rep)
		return errFailed
	}
	fmt.Println("The audit of all test payments says: yes")
	return nil
}

// startCopies makes a group of servers on this computer and starts them all.
func startCopies(dir string, g *Genesis, n int, opt node.Options) ([]*copies.Host, error) {
	addrs, err := freePorts(n)
	if err != nil {
		return nil, err
	}
	if err := copies.Create(dir, g, addrs); err != nil {
		return nil, err
	}
	return openCopies(dir, 0, n, opt)
}

func freePorts(n int) (addrs []string, err error) {
	for range n {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		defer ln.Close()
		addrs = append(addrs, ln.Addr().String())
	}
	return addrs, nil
}

// openCopies starts n servers, beginning after the first skip ones.
func openCopies(dir string, skip, n int, opt node.Options) (hosts []*copies.Host, err error) {
	for i := range n {
		h, err := copies.Open(copies.Folder(dir, skip+i+1), opt)
		if err == nil {
			hosts = append(hosts, h)
			err = h.Serve(http.NotFoundHandler())
		}
		if err != nil {
			for _, h := range hosts {
				h.Close()
			}
			return nil, err
		}
	}
	return hosts, nil
}

// leaderOf waits until one of the servers leads.
func leaderOf(hosts []*copies.Host) (int, *node.Node, error) {
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		for i, h := range hosts {
			if h != nil && h.Node().Status().Leading {
				return i + 1, h.Node(), nil
			}
		}
	}
	return 0, nil, errors.New("no server leads")
}

// copies measures a group. All servers share one computer and one disk, so real
// servers are faster; the delay stands for the distance between them.
func (b *bench) copies(servers, n, accounts, parallel int, delay time.Duration) error {
	fmt.Printf("%d servers on this one computer, encrypted connections, %v extra for each question and answer\n\n", servers, delay)
	hosts, err := startCopies(b.dir, b.g, servers, node.Options{Group: &node.Group{Delay: delay}})
	if err != nil {
		return err
	}
	defer func() {
		for _, h := range hosts {
			h.Close()
		}
	}()
	id, nd, err := leaderOf(hosts)
	if err != nil {
		return err
	}
	if err := b.fill(nd, accounts); err != nil {
		return err
	}
	pays := b.payments(n, false)
	cpu0 := cpuTime()
	d, lat, err := b.run(n, parallel, func(i int) error { _, err := nd.Submit(context.Background(), &pays[i]); return err })
	if err != nil {
		return err
	}
	cpu := cpuTime() - cpu0
	row(fmt.Sprintf("Payments saved by at least %d servers", servers/2+1), n, d)
	fmt.Printf("%-52s %12s typical, %s for the slowest 1%%\n", "   waiting time", percentile(lat, .5).Round(100*time.Microsecond), percentile(lat, .99).Round(100*time.Microsecond))
	if cpu > 0 {
		fmt.Printf("%-52s %12.0f microseconds\n", "   processor time per payment, all servers together", float64(cpu.Microseconds())/float64(n))
	}
	one := b.payments(200, false)
	_, lat, err = b.run(len(one), 1, func(i int) error { _, err := nd.Submit(context.Background(), &one[i]); return err })
	if err != nil {
		return err
	}
	fmt.Printf("%-52s %12s typical\n", "   waiting time of one payment on idle servers", percentile(lat, .5).Round(10*time.Microsecond))
	for id < len(hosts) && hosts[id-1].Node() != nd {
		id++
	}
	next := b.payments(1, false)[0]
	hosts[id-1].Kill()
	t := time.Now()
	for i := 0; ; i++ {
		if _, err = hosts[i%servers].Node().Submit(context.Background(), &next); err == nil {
			break
		}
		if time.Since(t) > 20*time.Second {
			return err
		}
		time.Sleep(time.Millisecond)
	}
	fmt.Printf("%-52s %12s\n", "The leader crashes: time until the next payment", time.Since(t).Round(time.Millisecond))
	return nil
}

// fill opens accounts and gives them money.
func (b *bench) fill(nd *node.Node, n int) error {
	i1, err := node.LoadKey(node.KeyPath(b.dir, "issuer1"))
	if err != nil {
		return err
	}
	i2, err := node.LoadKey(node.KeyPath(b.dir, "issuer2"))
	if err != nil {
		return err
	}
	b.keys, b.nos = make([]ed25519.PrivateKey, n), make([]AccountNo, n)
	_, _, err = b.run(n, 1000, func(i int) error {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		o := OpenOrder(b.g.Instance, k, uint32(i%3), nd.Now())
		r, err := nd.Submit(context.Background(), &o)
		if err != nil {
			return err
		}
		b.keys[i], b.nos[i] = k, r.Account
		m := SignedOrder{Order: Order{Op: OpIssue, Role: RoleIssuers, Safety: Standard, Instance: b.g.Instance, Txn: NewID(time.Now().UnixMilli()),
			Payee: r.Account, Amount: 10_000 * Micros, Code: CodeIssue, ValidUntil: nd.Now() + 60_000}}
		m.Sign(0, i1)
		m.Sign(1, i2)
		_, err = nd.Submit(context.Background(), &m)
		return err
	})
	if err != nil {
		return err
	}
	var c *ledger.Copy
	if err := nd.View(func(x *ledger.Core) { c = x.Copy() }); err != nil {
		return err
	}
	b.state = c.Encode()
	return nil
}

func (b *bench) payments(n int, oneShop bool) []SignedOrder {
	out := make([]SignedOrder, n)
	valid := time.Now().UnixMilli() + 9*60_000
	b.run(n, runtime.NumCPU(), func(i int) error {
		from, to := i%len(b.nos), (i*7+1)%len(b.nos)
		if oneShop {
			to = 0
		}
		if from == to {
			from = (from + 1) % len(b.nos)
		}
		out[i] = SignedOrder{Order: Order{Op: OpPay, Safety: Standard, Instance: b.g.Instance, Txn: NewID(time.Now().UnixMilli()), Account: b.nos[from],
			Payee: b.nos[to], Amount: Micros / 100, Code: CodePayment, ValidUntil: valid}}
		out[i].Sign(0, b.keys[from])
		return nil
	})
	return out
}

// core runs payments on one goroutine, with or without the log.
func (b *bench) core(name string, pays []SignedOrder, disk bool) error {
	c, err := ledger.Restore(*b.g, nil, b.state)
	if err != nil {
		return err
	}
	now := time.Now().UnixMilli()
	digests := make([]Hash, len(pays))
	for i := range pays {
		digests[i] = pays[i].Digest()
	}
	var l *store.Log
	if disk {
		if l, _, err = store.Open(filepath.Join(filepath.Dir(b.dir), "speed"), 1, store.Cursor{}, func(*store.Batch) error { return nil }); err != nil {
			return err
		}
		defer l.Close()
	}
	runtime.GC()
	t := time.Now()
	for i := range pays {
		es, err := c.Apply(&pays[i].Order, digests[i], now)
		if err != nil {
			return err
		}
		if !disk {
			continue
		}
		node.Record(c, l, &pays[i], es)
		if i%8192 == 8191 || i == len(pays)-1 {
			if err := l.Commit(now, nil); err != nil {
				return err
			}
		}
	}
	row(name, len(pays), time.Since(t))
	return c.Check()
}

// run calls fn(0..n-1) from many goroutines.
func (b *bench) run(n, parallel int, fn func(int) error) (time.Duration, []time.Duration, error) {
	var next atomic.Int64
	var wg sync.WaitGroup
	var once sync.Once
	var fail error
	lat := make([]time.Duration, n)
	t := time.Now()
	for range parallel {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				s := time.Now()
				if err := fn(i); err != nil {
					once.Do(func() { fail = err })
					next.Store(int64(n))
					return
				}
				lat[i] = time.Since(s)
			}
		}()
	}
	wg.Wait()
	return time.Since(t), lat, fail
}
