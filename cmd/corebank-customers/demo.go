package main

import (
	"bytes"
	"crypto/ed25519"
	"database/sql"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"corebank/internal/api"
	"corebank/internal/client"
	"corebank/internal/customers"
	. "corebank/internal/format"
	"corebank/internal/node"
)

// cmdDemo tells the story of the customer chapter with a real core and a real
// customer layer, connected over HTTP.
func cmdDemo(args []string) (err error) {
	f := set("demo")
	if err := parse(f, args); err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "corebank-customers-demo-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	coreDir, data := filepath.Join(dir, "core"), filepath.Join(dir, "customers")
	// must stops the story at the first thing that goes wrong.
	type stop struct{ error }
	defer func() {
		if p := recover(); p != nil {
			s, ok := p.(stop)
			if !ok {
				panic(p)
			}
			err = s.error
		}
	}()
	must := func(err error) {
		if err != nil {
			panic(stop{err})
		}
	}

	g, err := node.Init(coreDir, "TEST", node.DefaultFees(), 1_000_000*Micros, time.Now().UnixMilli())
	must(err)
	key := func(name string) ed25519.PrivateKey {
		k, err := node.LoadKey(node.KeyPath(coreDir, name))
		must(err)
		return k
	}
	// The core can be switched off and on in this story.
	var n *node.Node
	var web *http.Server
	address := "127.0.0.1:0"
	coreOn := func() {
		n, err = node.Open(coreDir, node.Options{})
		must(err)
		l, err := net.Listen("tcp", address)
		must(err)
		address = l.Addr().String()
		h, _ := (&api.Server{N: func() *node.Node { return n }}).Handlers()
		web = &http.Server{Handler: h}
		go web.Serve(l)
	}
	coreOff := func() { web.Close(); n.Close() }
	coreOn()
	defer func() { coreOff() }()
	core, err := client.Dial("http://" + address)
	must(err)
	s, err := customers.Open(data, *g, key("customers"), core, nil)
	must(err)
	defer s.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	door := &http.Server{Handler: s.Handler()}
	go door.Serve(l)
	defer door.Close()

	type person struct {
		*customers.Client
		id ID
	}
	ask := func(p person, r customers.Request) *customers.Answer {
		a, err := p.Ask(r)
		must(err)
		return a
	}
	enter := func(name string) person {
		k, _, err := newKey()
		must(err)
		p := person{Client: &customers.Client{URL: "http://" + l.Addr().String(), Core: core, Key: k}}
		p.id = ask(p, customers.Request{Action: "register", Profile: &customers.Profile{Name: name}}).Customer
		fmt.Printf("     %-22s customer %s\n", name, p.id)
		return p
	}
	open := func(p person, customer ID) AccountNo {
		k, _, err := newKey()
		must(err)
		a, err := p.OpenAccount(customer, k, 0)
		must(err)
		return a.Account
	}
	refused := func(what string, p person, r customers.Request) {
		_, err := p.Ask(r)
		fmt.Printf("     %-42s %v\n", what, err)
	}
	step := func(i int, s string) { fmt.Printf("\n%d. %s\n", i, s) }

	step(1, "Four people register. Each gets a random number that says nothing about them.")
	anna, ravi, mia, tom := enter("Anna Kowalska"), enter("Ravi"), enter("Mia"), enter("Tom")

	step(2, "Anna opens an account. This layer knows her name, the core knows only the number.")
	fmt.Println("     Account", open(anna, anna.id))

	step(3, "Anna and Ravi share an account. It belongs to one new customer, the couple.")
	couple := ask(anna, customers.Request{Action: "create", Kind: "group", Profile: &customers.Profile{Name: "Anna and Ravi"}}).Customer
	joint := open(anna, couple)
	ask(anna, customers.Request{Action: "invite", Customer: couple, Person: ravi.id})
	refused("Before Ravi agrees, he sees nothing:", ravi, customers.Request{Action: "show", Customer: couple})
	ask(ravi, customers.Request{Action: "accept", Customer: couple})
	v := ask(ravi, customers.Request{Action: "show", Customer: couple}).View
	fmt.Printf("     Ravi accepts. %d people may act now. The account is still %s\n", len(v.Actors), joint)

	step(4, "A river has a guardian. Only a court can choose another one.")
	river := ask(mia, customers.Request{Action: "create", Kind: "protected", Profile: &customers.Profile{Name: "The river"}}).Customer
	fmt.Println("     Account of the river", open(mia, river))
	refused("Mia tries to give the river to Tom:", mia, customers.Request{Action: "invite", Customer: river, Person: tom.id})
	court := person{Client: &customers.Client{URL: mia.URL, Core: core, Key: key("court")}}
	ask(court, customers.Request{Action: "court", Customer: river, Person: tom.id})
	refused("The court chooses Tom. Mia tries again:", mia, customers.Request{Action: "show", Customer: river})

	step(5, "The core is switched off while Tom opens an account. The order is saved and waits.")
	coreOff()
	time.AfterFunc(1500*time.Millisecond, coreOn)
	begin := time.Now()
	no := open(tom, tom.id)
	fmt.Printf("     After %.1f seconds the core is back. Account %s, opened once\n", time.Since(begin).Seconds(), no)

	step(6, "Anna leaves the couple and asks to be forgotten.")
	refused("While she still acts for the couple:", anna, customers.Request{Action: "forget"})
	ask(anna, customers.Request{Action: "leave", Customer: couple})
	ask(anna, customers.Request{Action: "forget"})
	files, _ := filepath.Glob(filepath.Join(data, "*"))
	found := false
	for _, x := range files {
		b, _ := os.ReadFile(x)
		found = found || bytes.Contains(b, []byte("Kowalska"))
	}
	fmt.Printf("     Her encrypted name and its key are deleted. Name found in the files: %v\n", found)

	step(7, "An independent check compares every line with its mark in the core.")
	for range 100 {
		w, err := s.Waiting()
		must(err)
		if w == 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	r, err := customers.Audit(data, node.LogPath(coreDir))
	must(err)
	printReport(r)
	good := r.OK && !found

	step(8, "Somebody with full access to the files gives Tom's account to Mia.")
	door.Close()
	copied := filepath.Join(dir, "changed")
	must(os.Mkdir(copied, 0o700))
	db, err := sql.Open("sqlite", customers.LedgerPath(data))
	must(err)
	defer db.Close()
	_, err = db.Exec(`VACUUM INTO ?`, customers.LedgerPath(copied))
	must(err)
	db2, err := sql.Open("sqlite", customers.LedgerPath(copied))
	must(err)
	defer db2.Close()
	change := `UPDATE customer_entry SET customer_id = ? WHERE account_no = ?`
	_, err = db2.Exec(change, mia.id[:], no.String())
	fmt.Println("     The database refuses:", err)
	_, err = db2.Exec(`DROP TRIGGER customer_entry_no_change`)
	must(err)
	_, err = db2.Exec(change, mia.id[:], no.String())
	must(err)
	fmt.Println("     They remove this protection and do it anyway. The check again:")
	r, err = customers.Audit(copied, node.LogPath(coreDir))
	must(err)
	printReport(r)
	if !good || r.OK {
		return errFailed
	}
	return nil
}
