// Command corebank is the whole system in one program.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"corebank/internal/api"
	"corebank/internal/audit"
	"corebank/internal/client"
	"corebank/internal/copies"
	"corebank/internal/fees"
	. "corebank/internal/format"
	"corebank/internal/logs"
	"corebank/internal/node"
)

const usage = `corebank 0.4 - a small, immutable ledger core

Try it
  corebank demo                    a complete story in a temporary folder
  corebank demo-copies             five servers crash one after the other
  corebank serve -demo             server with a web page and free test money

Run a system
  corebank init   -data DIR        create a new system and its keys
  corebank serve  -data DIR        start the server
  corebank init   -data DIR -copies 5    a system on five servers; each gets a folder
  corebank rebuild -data DIR             get a damaged copy again from the other servers
  corebank issue  -data DIR -to ACCOUNT -amount 100
  corebank fees   -data DIR -key FILE [-day 2026-12-26]   one fee server (run it with both keys)
  corebank witness -file FILE      keep an independent copy of the checkpoints

Use an account (the key stays in the wallet file)
  corebank wallet open|balance|statement|pay|hold|commit|release|correct -wallet FILE ...

Check it
  corebank audit  -data DIR [-witness FILE] [-json]
  corebank scan-logs -dir DIR [-json]
  corebank import-log -log kernel -dir DIR < journal.json
  corebank bench                   measure the speed of this computer

Add -h after a command to see its options.
`

func main() {
	cmds := map[string]func([]string) error{"init": cmdInit, "rebuild": cmdRebuild, "serve": cmdServe, "issue": cmdIssue, "fees": cmdFees,
		"witness": cmdWitness, "wallet": cmdWallet, "audit": cmdAudit, "scan-logs": cmdScan,
		"import-log": cmdImport, "bench": cmdBench, "demo": cmdDemo, "demo-copies": cmdDemoCopies}
	if len(os.Args) < 2 || cmds[os.Args[1]] == nil {
		fmt.Print(usage)
		if len(os.Args) > 1 && os.Args[1] != "help" {
			os.Exit(2)
		}
		return
	}
	if err := cmds[os.Args[1]](os.Args[2:]); err != nil {
		if err != errFailed {
			fmt.Fprintln(os.Stderr, "corebank:", err)
		}
		os.Exit(1)
	}
}

// errFailed means the answer was printed and it was "no".
var errFailed = errors.New("failed")

func parse(f *flag.FlagSet, args []string) error {
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() > 0 {
		return fmt.Errorf("unexpected %q", f.Arg(0))
	}
	return nil
}

func set(name string) *flag.FlagSet { return flag.NewFlagSet(name, flag.ExitOnError) }

func printJSON(v any) {
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	e.Encode(v)
}

func cmdInit(args []string) error {
	f := set("init")
	data := f.String("data", "corebank-data", "data folder")
	currency := f.String("currency", "TEST", "currency code; one system has one currency")
	servers := f.Int("copies", 1, "number of servers that keep the ledger: 1, 3, 5 or 7")
	addrs := f.String("addresses", "", "addresses for the connection between the servers, with commas (default: this computer, ports from 9101)")
	limit := f.String("yearly-limit", "1000000000", "most new money per year")
	table := f.String("fee-table", "", "JSON file with the fee table (default: an example)")
	if err := parse(f, args); err != nil {
		return err
	}
	if *servers < 1 || *servers%2 == 0 || *servers > 7 {
		return errors.New("-copies must be 1, 3, 5 or 7")
	}
	g, err := initSystem(*data, *currency, *limit, *table)
	if err != nil {
		return err
	}
	if *servers != 1 {
		if err := initCopies(*data, g, *servers, *addrs); err != nil {
			return err
		}
	}
	fmt.Printf("New %s system in %s\nIssuance account %s\nFee account      %s\n", g.Currency, *data, g.IssuanceAccount, g.FeeAccount)
	if *servers != 1 {
		fmt.Printf("\nEach server has its own folder: %s to %s.\nMove each folder to its server and start it there with \"corebank serve -data FOLDER\".\nThe folder %s/keys holds seven keys. Give them to the people they belong to and\nremove them from this computer.\n",
			copies.Folder(*data, 1), copies.Folder(*data, *servers), *data)
		return nil
	}
	fmt.Printf("\nThe folder %s/keys holds seven keys. The server needs only operator.key.\nGive the others to the people they belong to and remove them from this computer.\n", *data)
	return nil
}

// initCopies makes one folder for each server and takes the ledger out of data,
// so that nobody starts a server there by mistake.
func initCopies(data string, g *Genesis, servers int, addrs string) error {
	list := strings.Split(addrs, ",")
	if addrs == "" {
		list = nil
		for i := range servers {
			list = append(list, fmt.Sprintf("127.0.0.1:%d", 9101+i))
		}
	}
	if len(list) != servers {
		return fmt.Errorf("%d servers need %d addresses", servers, servers)
	}
	if err := copies.Create(data, g, list); err != nil {
		return err
	}
	return os.RemoveAll(node.LogPath(data))
}

func cmdRebuild(args []string) error {
	f := set("rebuild")
	data := f.String("data", "", "data folder of one server of a group; stop the server first")
	if err := parse(f, args); err != nil {
		return err
	}
	aside, err := node.Rebuild(*data, time.Now().UnixMilli())
	if err != nil {
		return err
	}
	fmt.Printf("The old files are in %s.\nStart the server again. It gets the whole ledger from the others and checks every byte.\n", aside)
	return nil
}

func initSystem(data, currency, limit, table string) (*Genesis, error) {
	max, err := ParseMoney(limit)
	if err != nil {
		return nil, err
	}
	fees := node.DefaultFees()
	if table != "" {
		b, err := os.ReadFile(table)
		if err != nil {
			return nil, err
		}
		fees = FeeTable{}
		if err := json.Unmarshal(b, &fees); err != nil {
			return nil, err
		}
	}
	return node.Init(data, currency, fees, max, time.Now().UnixMilli())
}

func cmdServe(args []string) error {
	f := set("serve")
	data := f.String("data", "corebank-data", "data folder")
	addr := f.String("addr", "127.0.0.1:8080", "address to listen on")
	name := f.String("server", "core-1", "name of this server in the logs")
	every := f.Duration("checkpoint", 10*time.Second, "time between checkpoints")
	snap := f.Duration("snapshot", 5*time.Minute, "time between snapshots")
	size := f.Int64("file-size", 1<<30, "bytes after which a ledger file is sealed")
	full := f.Bool("full", false, "read the whole ledger again at the start, not only what is newer than the snapshot")
	demo := f.Bool("demo", false, "give free test money to anyone; creates the system if needed")
	if err := parse(f, args); err != nil {
		return err
	}
	if _, err := os.Stat(node.LogPath(*data)); err != nil && *demo {
		if _, err := initSystem(*data, "TEST", "1000000000", ""); err != nil {
			return err
		}
	}
	db, err := logs.Open(node.LogsDir(*data), "database", *name)
	if err != nil {
		return err
	}
	defer db.Close()
	app, err := logs.Open(node.LogsDir(*data), "application", *name)
	if err != nil {
		return err
	}
	defer app.Close()
	h, err := copies.Open(*data, node.Options{CheckpointEvery: *every, SnapshotEvery: *snap, SegmentSize: *size, Full: *full, Log: db})
	if err != nil {
		return err
	}
	defer h.Close()
	s := &api.Server{N: h.Node, Log: app, Forward: h.Forward()}
	if *demo {
		for _, k := range []string{"issuer1", "issuer2"} {
			key, err := node.LoadKey(node.KeyPath(*data, k))
			if err != nil {
				return err
			}
			s.Issuers = append(s.Issuers, key)
		}
		app.Write(logs.Warning, "A3009", "", nil)
	}
	outer, inner := s.Handlers()
	if err := h.Serve(inner); err != nil {
		return err
	}
	web := &http.Server{Addr: *addr, Handler: outer, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fail := make(chan error, 1)
	go func() { fail <- web.ListenAndServe() }()
	app.Write(logs.Info, "A3007", "", nil)
	fmt.Printf("corebank %s, currency %s, http://%s\n", api.Version, h.Node().G.Currency, *addr)
	select {
	case err := <-fail:
		return err
	case <-ctx.Done():
	}
	fmt.Println("stopping")
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	web.Shutdown(c)
	app.Write(logs.Info, "A3008", "", nil)
	return nil
}

func cmdIssue(args []string) error {
	f := set("issue")
	data := f.String("data", "corebank-data", "data folder with keys/issuer1.key and issuer2.key")
	url := f.String("url", "http://127.0.0.1:8080", "server")
	to := f.String("to", "", "receiving account")
	amount := f.String("amount", "", "amount")
	if err := parse(f, args); err != nil {
		return err
	}
	c, err := client.Dial(*url)
	if err != nil {
		return err
	}
	a, err := ParseAccountNo(*to)
	if err != nil {
		return err
	}
	v, err := ParseMoney(*amount)
	if err != nil {
		return err
	}
	o := SignedOrder{Order: Order{Op: OpIssue, Role: RoleIssuers, Safety: Standard, Instance: c.G.Instance,
		Txn: NewID(c.Now()), Payee: a, Amount: v, Code: CodeIssue, ValidUntil: c.Now() + 60_000}}
	for i, k := range []string{"issuer1", "issuer2"} {
		key, err := node.LoadKey(node.KeyPath(*data, k))
		if err != nil {
			return err
		}
		o.Sign(i, key)
	}
	r, err := c.Send(&o)
	if err != nil {
		return err
	}
	fmt.Printf("Issued %s %s to %s\nTransaction %s\n", Money(v), c.G.Currency, a, r.Txn)
	return nil
}

func cmdFees(args []string) error {
	f := set("fees")
	data := f.String("data", "corebank-data", "data folder, or a folder with a copy of the ledger folder")
	key := f.String("key", "", "key file of this fee server")
	url := f.String("url", "http://127.0.0.1:8080", "server")
	day := f.String("day", "", "UTC day such as 2026-12-26 (default: yesterday)")
	if err := parse(f, args); err != nil {
		return err
	}
	d := DayOf(time.Now().UnixMilli()) - 1
	if *day != "" {
		t, err := time.Parse(time.DateOnly, *day)
		if err != nil {
			return err
		}
		d = DayOf(t.UnixMilli())
	}
	k, err := node.LoadKey(*key)
	if err != nil {
		return err
	}
	c, err := client.Dial(*url)
	if err != nil {
		return err
	}
	list, total, err := feeOrders(*data, d, k)
	if err != nil {
		return err
	}
	a, err := c.SendFees(list)
	if err != nil {
		return err
	}
	fmt.Printf("%s: %d accounts, %s in fees\nposted %d, waiting for the other fee server %d, different result %d, refused %d\n",
		time.UnixMilli(d*DayMs).UTC().Format(time.DateOnly), len(list), Money(total), a.Posted, a.Waiting, a.Differs, a.Refused)
	if a.Differs+a.Refused > 0 {
		return errFailed
	}
	return nil
}

func feeOrders(data string, day int64, k ed25519.PrivateKey) ([]SignedOrder, int64, error) {
	g, list, err := fees.Calculate(node.LogPath(data), day)
	if err != nil {
		return nil, 0, err
	}
	slot := -1
	for i, p := range g.FeeServerKeys {
		if p == node.Public(k) {
			slot = i
		}
	}
	if slot < 0 {
		return nil, 0, errors.New("this key is not one of the two fee server keys")
	}
	var total int64
	for i := range list {
		list[i].Sign(slot, k)
		total += list[i].Amount
	}
	return list, total, nil
}

func cmdWitness(args []string) error {
	f := set("witness")
	url := f.String("url", "http://127.0.0.1:8080", "server")
	file := f.String("file", "witness.jsonl", "the witness's own copy; keep it on another computer")
	every := f.Duration("every", 0, "keep running and ask again after this time")
	if err := parse(f, args); err != nil {
		return err
	}
	for {
		n, total, err := witnessOnce(*url, *file)
		if err != nil {
			fmt.Println("ALARM:", err)
			if *every == 0 {
				return errFailed
			}
		} else {
			fmt.Printf("%d new checkpoints, %d in total, one unbroken history\n", n, total)
		}
		if *every == 0 {
			return nil
		}
		time.Sleep(*every)
	}
}

// witnessOnce adds new checkpoints to the witness's own file. The last one it
// already has must still be on the server, unchanged.
func witnessOnce(url, file string) (added, total int, err error) {
	c, err := client.Dial(url)
	if err != nil {
		return 0, 0, err
	}
	w, err := os.OpenFile(file, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return 0, 0, err
	}
	defer w.Close()
	mine, good, err := node.ReadCheckpoints(w, Hash{})
	if err != nil {
		return 0, 0, err
	}
	key := c.G.OperatorKey
	if len(mine) > 0 && !mine[len(mine)-1].SignedBy(key) {
		return 0, len(mine), errors.New("the server now uses a different operator key")
	}
	if err := w.Truncate(good); err != nil {
		return 0, 0, err
	}
	if _, err := w.Seek(good, 0); err != nil {
		return 0, 0, err
	}
	for {
		from := uint64(max(len(mine), 1))
		got, err := c.Checkpoints(from)
		if err != nil {
			return added, len(mine), err
		}
		if len(mine) > 0 {
			if len(got) == 0 || got[0] != mine[len(mine)-1] {
				return added, len(mine), errors.New("the server shows a different history than before")
			}
			got = got[1:]
		}
		if len(got) == 0 {
			return added, len(mine), w.Sync()
		}
		for _, x := range got {
			var prev Hash
			if len(mine) > 0 {
				prev = mine[len(mine)-1].Hash()
			}
			if x.Previous != prev || x.Number != uint64(len(mine))+1 || !x.SignedBy(key) {
				return added, len(mine), fmt.Errorf("checkpoint %d is not signed or does not follow", x.Number)
			}
			b, _ := json.Marshal(x)
			if _, err := w.Write(append(b, '\n')); err != nil {
				return added, len(mine), err
			}
			mine = append(mine, x)
			added++
		}
	}
}

func readCheckpointFile(path string) ([]Checkpoint, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	cps, _, err := node.ReadCheckpoints(f, Hash{})
	return cps, err
}

func cmdAudit(args []string) error {
	f := set("audit")
	data := f.String("data", "corebank-data", "data folder, or a folder with a copy of the ledger folder")
	witness := f.String("witness", "", "file kept by a witness")
	receipt := f.String("receipt", "", "file with a JSON list of receipts to check")
	asJSON := f.Bool("json", false, "print the full report as JSON")
	if err := parse(f, args); err != nil {
		return err
	}
	in := audit.Input{Log: node.LogPath(*data), Now: time.Now().UnixMilli()}
	var err error
	if in.Checkpoints, err = readCheckpointFile(node.CheckpointPath(*data)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if *witness != "" {
		if in.Witnessed, err = readCheckpointFile(*witness); err != nil {
			return err
		}
	}
	if *receipt != "" {
		b, err := os.ReadFile(*receipt)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &in.Receipts); err != nil {
			return err
		}
	}
	start := time.Now()
	rep, err := audit.Run(in)
	if err != nil {
		return err
	}
	if *asJSON {
		printJSON(rep)
	} else {
		printReport(rep)
		fmt.Printf("Time: %.2f s\n", time.Since(start).Seconds())
	}
	if !rep.OK {
		return errFailed
	}
	return nil
}

func printReport(r *audit.Report) {
	for i := 1; i < len(audit.Checks); i++ {
		mark, note := "yes", ""
		switch {
		case r.Failed[i] > 0:
			mark = "NO "
		case !r.Complete:
			mark, note = "?  ", " (not finished: the log cannot be read to the end)"
		case i == 7 && r.Checkpoints == 0, i == 8 && r.Receipts == 0:
			mark, note = "-  ", " (none given)"
		}
		fmt.Printf("  %s %s%s\n", mark, audit.Checks[i], note)
	}
	for i, x := range r.Findings {
		if i == 5 {
			fmt.Printf("  ... and %d more\n", len(r.Findings)-i)
			break
		}
		fmt.Printf("  problem: %s (batch %d, byte %d)\n", x.Text, x.Batch, x.Byte)
	}
	if r.Complete {
		fmt.Printf("%d entries, %d orders, %d accounts, %d batches, money in existence %s\n", r.Entries, r.Orders, r.Accounts, r.Batches, Money(r.Money))
	}
	if r.FeeDaysOpen > 0 {
		fmt.Printf("%d past account-days still wait for their fee\n", r.FeeDaysOpen)
	}
	if r.OK {
		fmt.Println("RESULT: YES, the ledger is correct")
	} else {
		fmt.Println("RESULT: NO, the ledger is not correct")
	}
}

func cmdScan(args []string) error {
	f := set("scan-logs")
	dir := f.String("dir", "corebank-data/logs", "folder with the four logs")
	asJSON := f.Bool("json", false, "print the report as JSON, for example for an AI tool")
	if err := parse(f, args); err != nil {
		return err
	}
	r, err := logs.Scan(*dir)
	if err != nil {
		return err
	}
	if *asJSON {
		printJSON(r)
	} else {
		for _, name := range logs.Order {
			if n, ok := r.Lines[name]; ok {
				fmt.Printf("%-12s %d lines\n", name, n)
			} else {
				fmt.Printf("%-12s missing\n", name)
			}
		}
		for _, x := range r.Broken {
			fmt.Printf("CHANGED   %s line %d: %s\n", x.Log, x.Line, x.Meaning)
		}
		for _, x := range r.Findings {
			fmt.Printf("%-9s %s line %d, %s, %d times: %s\n", x.Level, x.Log, x.Line, x.Code, x.Count, x.Meaning)
		}
		if len(r.Broken)+len(r.Findings) == 0 {
			fmt.Println("nothing to look at")
		}
	}
	if len(r.Broken) > 0 {
		return errFailed
	}
	return nil
}

func cmdImport(args []string) error {
	f := set("import-log")
	name := f.String("log", "", "kernel (from journalctl -k -o json) or os (from journalctl -o json)")
	dir := f.String("dir", "corebank-data/logs", "folder with the four logs")
	server := f.String("server", "core-1", "name of this server")
	if err := parse(f, args); err != nil {
		return err
	}
	if *name != "kernel" && *name != "os" {
		return errors.New("-log must be kernel or os; the server writes the other two itself")
	}
	w, err := logs.Open(*dir, *name, *server)
	if err != nil {
		return err
	}
	defer w.Close()
	n, err := logs.ImportJournal(os.Stdin, w)
	fmt.Printf("%d lines added to the %s log\n", n, *name)
	return err
}

func machine() string {
	cpu := ""
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if k, v, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(k) == "model name" {
				cpu = ", " + strings.TrimSpace(v)
				break
			}
		}
	}
	return fmt.Sprintf("%s/%s, %d processor cores%s", runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), cpu)
}

func percentile(d []time.Duration, p float64) time.Duration {
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	return d[min(len(d)-1, int(float64(len(d))*p))]
}
