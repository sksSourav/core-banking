// Command corebank-customers is the customer layer, ring 1: who owns which
// account. It is a separate program, so the core never gets a name and never
// needs a library.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"corebank/internal/client"
	"corebank/internal/customers"
	. "corebank/internal/format"
	"corebank/internal/logs"
	"corebank/internal/node"
)

const usage = `corebank-customers 0.4 - who owns which account

Try it
  corebank-customers demo          a complete story in a temporary folder

Run it, beside a core that is running
  corebank-customers serve -data DIR -core URL -key DIR/keys/customers.key
  corebank-customers audit -data DIR -core-data DIR    compare it with the core's ledger

Be a customer (the key stays in the person file)
  corebank-customers me register -name "Anna" [-contact TEXT]
  corebank-customers me show     [-customer NUMBER]
  corebank-customers me open     [-customer NUMBER] -wallet FILE    a new account
  corebank-customers me create   -kind organisation|group|protected -name "Bakery"
  corebank-customers me invite   -customer NUMBER -person NUMBER
  corebank-customers me accept   -customer NUMBER
  corebank-customers me leave    -customer NUMBER
  corebank-customers me remove   -customer NUMBER -person NUMBER    organisations only
  corebank-customers me forget   delete my name and my key here

A court
  corebank-customers court -key FILE -customer NUMBER -person NUMBER    choose a new guardian

Add -h after a command to see its options.
`

func main() {
	cmds := map[string]func([]string) error{"serve": cmdServe, "audit": cmdAudit, "me": cmdMe, "court": cmdCourt, "demo": cmdDemo}
	if len(os.Args) < 2 || cmds[os.Args[1]] == nil {
		fmt.Print(usage)
		if len(os.Args) > 1 && os.Args[1] != "help" {
			os.Exit(2)
		}
		return
	}
	if err := cmds[os.Args[1]](os.Args[2:]); err != nil {
		if err != errFailed {
			fmt.Fprintln(os.Stderr, "corebank-customers:", err)
		}
		os.Exit(1)
	}
}

// errFailed means the answer was printed and it was "no".
var errFailed = errors.New("failed")

func set(name string) *flag.FlagSet { return flag.NewFlagSet(name, flag.ExitOnError) }

func parse(f *flag.FlagSet, args []string) error {
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() > 0 {
		return fmt.Errorf("unexpected %q", f.Arg(0))
	}
	return nil
}

func cmdServe(args []string) error {
	f := set("serve")
	data := f.String("data", "customers-data", "data folder of the customer layer")
	core := f.String("core", "http://127.0.0.1:8080", "the core; several servers with commas")
	keyFile := f.String("key", "corebank-data/keys/customers.key", "key of the customer layer")
	addr := f.String("addr", "127.0.0.1:8090", "address to listen on")
	name := f.String("server", "customers-1", "name of this server in the logs")
	if err := parse(f, args); err != nil {
		return err
	}
	key, err := node.LoadKey(*keyFile)
	if err != nil {
		return err
	}
	log, err := logs.Open(node.LogsDir(*data), "application", *name)
	if err != nil {
		return err
	}
	defer log.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// After a power cut the core may start later than this program.
	c, err := client.Dial(*core)
	if err != nil {
		fmt.Println("waiting for the core:", err)
		log.Write(logs.Warning, "A3013", "", nil)
	}
	for ; err != nil; c, err = client.Dial(*core) {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
	}
	s, err := customers.Open(*data, c.G, key, c, log)
	if err != nil {
		return err
	}
	defer s.Close()
	web := &http.Server{Addr: *addr, Handler: s.Handler(), ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10}
	fail := make(chan error, 1)
	go func() { fail <- web.ListenAndServe() }()
	log.Write(logs.Info, "A3007", "", nil)
	fmt.Printf("customer layer for %s, http://%s\n", c.G.Currency, *addr)
	select {
	case err := <-fail:
		return err
	case <-ctx.Done():
	}
	fmt.Println("stopping")
	end, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	web.Shutdown(end)
	log.Write(logs.Info, "A3008", "", nil)
	return nil
}

func cmdAudit(args []string) error {
	f := set("audit")
	data := f.String("data", "customers-data", "data folder of the customer layer")
	core := f.String("core-data", "corebank-data", "data folder of the core, or a copy with its ledger folder")
	asJSON := f.Bool("json", false, "print the report as JSON")
	if err := parse(f, args); err != nil {
		return err
	}
	r, err := customers.Audit(*data, node.LogPath(*core))
	if err != nil {
		return err
	}
	if *asJSON {
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		e.Encode(r)
	} else {
		printReport(r)
	}
	if !r.OK {
		return errFailed
	}
	return nil
}

func printReport(r *customers.Report) {
	answer := "YES"
	if !r.OK {
		answer = "NO"
	}
	fmt.Printf("Do the customer ledger and the core agree? %s\n", answer)
	fmt.Printf("  %d lines, %d accounts with a customer, %d without one, %d marks on the way\n", r.Lines, r.Accounts, r.Unlinked, r.Waiting)
	for _, x := range r.Findings {
		fmt.Println("  -", x)
	}
}

// Me is a person's own file.
type Me struct {
	URL      string `json:"url"`
	Core     string `json:"core"`
	Customer ID     `json:"customer,omitzero"`
	Key      string `json:"private_key"`
}

// Wallet is the file that "corebank wallet" uses.
type Wallet struct {
	URL      string    `json:"url"`
	Instance ID        `json:"instance"`
	Account  AccountNo `json:"account"`
	Key      string    `json:"private_key"`
}

// save writes a file with a private key. A half-written file never replaces a good one.
func save(file string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(file+".new", append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(file+".new", file)
}

func newKey() (ed25519.PrivateKey, string, error) {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	return k, hex.EncodeToString(k.Seed()), nil
}

func cmdMe(args []string) error {
	if len(args) == 0 {
		return errors.New("which command?\n" + usage)
	}
	action := args[0]
	f := set("me " + action)
	file := f.String("me", "me.json", "file of this person")
	url := f.String("url", "http://127.0.0.1:8090", "customer layer (only for register)")
	core := f.String("core", "http://127.0.0.1:8080", "the core (only for register)")
	name := f.String("name", "", "name")
	contact := f.String("contact", "", "how to reach this customer")
	kind := f.String("kind", "", "organisation, group or protected")
	customer := f.String("customer", "", "number of the customer to act for (default: this person)")
	other := f.String("person", "", "number of the other person")
	wallet := f.String("wallet", "wallet.json", "new wallet file (only for open)")
	zone := f.Uint("zone", 0, "home zone number (only for open)")
	if err := parse(f, args[1:]); err != nil {
		return err
	}
	var me Me
	b, err := os.ReadFile(*file)
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &me); err != nil {
			return err
		}
	case !errors.Is(err, os.ErrNotExist) || action != "register":
		return err
	default:
		// The key is saved first. If the answer gets lost, register again.
		me = Me{URL: *url, Core: *core}
		if _, me.Key, err = newKey(); err != nil {
			return err
		}
		if err := save(*file, me); err != nil {
			return err
		}
	}
	if action == "register" && !me.Customer.IsZero() {
		return errors.New(*file + " already belongs to a person")
	}
	seed, err := hex.DecodeString(me.Key)
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("the person file is damaged")
	}
	c, err := connect(me.URL, me.Core, ed25519.NewKeyFromSeed(seed))
	if err != nil {
		return err
	}
	r := customers.Request{Action: action, Kind: *kind, Customer: me.Customer}
	if err := ids(&r, *customer, *other); err != nil {
		return err
	}
	if *name != "" {
		r.Profile = &customers.Profile{Name: *name, Contact: *contact}
	}
	switch action {
	case "register", "create", "invite", "accept", "leave", "remove", "forget", "show":
	case "open":
		return openAccount(c, r.Customer, *wallet, me.Core, uint32(*zone))
	default:
		return errors.New("unknown command\n" + usage)
	}
	a, err := c.Ask(r)
	var no *client.Refused
	if action == "register" && errors.As(err, &no) && no.Code == customers.ErrKnown.Code { // the first answer got lost
		if a, err = c.Ask(customers.Request{Action: "show"}); err == nil {
			a.Customer, a.View = a.View.Customer, nil
		}
	}
	if err != nil {
		return err
	}
	switch action {
	case "register":
		me.Customer = a.Customer
		if err := save(*file, me); err != nil {
			return err
		}
		fmt.Printf("You are customer %s, file %s\n", a.Customer, *file)
	case "create":
		fmt.Printf("New customer %s\n", a.Customer)
	case "show":
		show(a.View)
	case "forget":
		fmt.Printf("Your name and your key are deleted. Your accounts stay in the ledger under a number\nthat no longer leads to you, and their wallet files still work.\n")
	default:
		fmt.Println("done")
	}
	return nil
}

func connect(url, core string, key ed25519.PrivateKey) (*customers.Client, error) {
	c, err := client.Dial(core)
	if err != nil {
		return nil, err
	}
	return &customers.Client{URL: url, Core: c, Key: key}, nil
}

func ids(r *customers.Request, customer, person string) error {
	for _, x := range []struct {
		to   *ID
		text string
	}{{&r.Customer, customer}, {&r.Person, person}} {
		if x.text != "" {
			if err := x.to.UnmarshalText([]byte(x.text)); err != nil {
				return fmt.Errorf("%q is not a customer number", x.text)
			}
		}
	}
	return nil
}

func openAccount(c *customers.Client, customer ID, file, core string, zone uint32) error {
	if _, err := os.Stat(file); err == nil {
		return errors.New(file + " already exists")
	}
	k, text, err := newKey()
	if err != nil {
		return err
	}
	// The key is saved first, so that a new account can never lose its key.
	w := Wallet{URL: core, Instance: c.Core.G.Instance, Key: text}
	if err := save(file, w); err != nil {
		return err
	}
	a, err := c.OpenAccount(customer, k, zone)
	if err != nil {
		var no *client.Refused
		if errors.As(err, &no) && no.Code != customers.ErrWaiting.Code {
			os.Remove(file) // refused, so there is no account with this key
			return err
		}
		return fmt.Errorf("%w\nThe account may still be opened. Keep %s: it holds the key. \"me show\" lists the account number", err, file)
	}
	w.Account = a.Account
	if err := save(file, w); err != nil {
		return err
	}
	fmt.Printf("Account %s, wallet file %s\n", a.Account, file)
	return nil
}

func show(v *customers.View) {
	fmt.Printf("Customer %s (%s)\n  Name     %s\n", v.Customer, v.Kind, v.Profile.Name)
	if v.Profile.Contact != "" {
		fmt.Printf("  Contact  %s\n", v.Profile.Contact)
	}
	for _, a := range v.Accounts {
		fmt.Println("  Account ", a)
	}
	for _, x := range v.Actors {
		fmt.Printf("  %s may act for it as %s\n", x.Customer, x.Role)
	}
	for _, x := range v.ActsFor {
		fmt.Printf("  May act for %s as %s\n", x.Customer, x.Role)
	}
	for _, x := range v.Invitations {
		fmt.Printf("  Invited by the %s %s\n", x.Role, x.Customer)
	}
}

func cmdCourt(args []string) error {
	f := set("court")
	keyFile := f.String("key", "corebank-data/keys/court.key", "key of the court")
	url := f.String("url", "http://127.0.0.1:8090", "customer layer")
	core := f.String("core", "http://127.0.0.1:8080", "the core")
	customer := f.String("customer", "", "number of the protected being")
	person := f.String("person", "", "number of the new guardian")
	if err := parse(f, args); err != nil {
		return err
	}
	key, err := node.LoadKey(*keyFile)
	if err != nil {
		return err
	}
	c, err := connect(*url, *core, key)
	if err != nil {
		return err
	}
	r := customers.Request{Action: "court"}
	if err := ids(&r, *customer, *person); err != nil {
		return err
	}
	if _, err := c.Ask(r); err != nil {
		return err
	}
	fmt.Println("done")
	return nil
}
