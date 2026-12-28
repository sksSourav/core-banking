package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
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
	if err := b.fill(*accounts); err != nil {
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
	nd, err := node.Open(b.dir, node.Options{})
	if err != nil {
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
	srv := &http.Server{Handler: (&api.Server{N: nd}).Handler()}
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

	// 6. Reading it all again.
	st, err := os.Stat(node.LogPath(b.dir))
	if err != nil {
		return err
	}
	t = time.Now()
	nd, err = node.Open(b.dir, node.Options{})
	if err != nil {
		return err
	}
	var entries uint64
	nd.View(func(c *ledger.Core) { entries = c.Entries() })
	d = time.Since(t)
	nd.Close()
	fmt.Println()
	row("Restart: entries replayed and compared", int(entries), d)
	t = time.Now()
	rep, err := audit.Run(audit.Input{Log: node.LogPath(b.dir), Now: time.Now().UnixMilli()})
	if err != nil {
		return err
	}
	row("Audit: entries checked, with every signature", int(rep.Entries), time.Since(t))
	fmt.Printf("%-52s %12.0f bytes\n", "Log size per payment", float64(st.Size())/float64(rep.Orders))
	if !rep.OK {
		printReport(rep)
		return errFailed
	}
	fmt.Println("The audit of all test payments says: yes")
	return nil
}

// fill opens accounts and gives them money.
func (b *bench) fill(n int) error {
	nd, err := node.Open(b.dir, node.Options{})
	if err != nil {
		return err
	}
	defer nd.Close()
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
		m := SignedOrder{Order: Order{Op: OpIssue, Role: RoleIssuers, Safety: Standard, Instance: b.g.Instance, Txn: node.NewID(),
			Payee: r.Account, Amount: 10_000 * Micros, Code: CodeIssue, ValidUntil: nd.Now() + 60_000}}
		m.Sign(0, i1)
		m.Sign(1, i2)
		_, err = nd.Submit(context.Background(), &m)
		return err
	})
	return err
}

func (b *bench) payments(n int, oneShop bool) []SignedOrder {
	out := make([]SignedOrder, n)
	valid := time.Now().UnixMilli() + 3600_000
	b.run(n, runtime.NumCPU(), func(i int) error {
		from, to := i%len(b.nos), (i*7+1)%len(b.nos)
		if oneShop {
			to = 0
		}
		if from == to {
			from = (from + 1) % len(b.nos)
		}
		out[i] = SignedOrder{Order: Order{Op: OpPay, Safety: Standard, Instance: b.g.Instance, Txn: node.NewID(), Account: b.nos[from],
			Payee: b.nos[to], Amount: Micros / 100, Code: CodePayment, ValidUntil: valid}}
		out[i].Sign(0, b.keys[from])
		return nil
	})
	return out
}

// core runs payments on one goroutine, with or without the log.
func (b *bench) core(name string, pays []SignedOrder, disk bool) error {
	c, err := ledger.New(*b.g)
	if err != nil {
		return err
	}
	now := time.Now().UnixMilli()
	_, err = store.Read(node.LogPath(b.dir), func(x *store.Batch) error {
		for _, r := range x.Records {
			if r.Type == store.RecOrder {
				s, err := DecodeSignedOrder(r.Data)
				if err != nil {
					return err
				}
				if _, err := c.Apply(&s.Order, s.Digest(), x.UTCms); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	digests := make([]Hash, len(pays))
	for i := range pays {
		digests[i] = pays[i].Digest()
	}
	var l *store.Log
	if disk {
		if l, _, err = store.Open(filepath.Join(filepath.Dir(b.dir), "speed.log"), 1, func(*store.Batch) error { return nil }); err != nil {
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
		l.AddOrder(&pays[i])
		for j := range es {
			l.Add(store.RecEntry, es[j][:])
		}
		if i%8192 == 8191 || i == len(pays)-1 {
			if err := l.Commit(now); err != nil {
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
