package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"corebank/internal/client"
	. "corebank/internal/format"
	"corebank/internal/node"
)

// Wallet is one account with its private key.
type Wallet struct {
	URL      string    `json:"url"`
	Instance ID        `json:"instance"`
	Account  AccountNo `json:"account"`
	Key      string    `json:"private_key"`
}

const walletUsage = `corebank wallet COMMAND -wallet FILE
  open      [-zone 0]                    open an account and create FILE
  balance
  statement                              history, checked against the public checkpoint
  pay       -to ACCOUNT -amount 12.50    pay now
  hold      -to ACCOUNT -amount 12.50 [-for 10m]   only reserve the money
  commit    -txn NUMBER                  payer: complete a hold
  release   -txn NUMBER                  payee: decline a hold
  correct   -txn NUMBER -to PAYER -amount 12.50    receiver: send money back`

func cmdWallet(args []string) error {
	if len(args) == 0 {
		return errors.New("which wallet command?\n" + walletUsage)
	}
	f := set("wallet " + args[0])
	file := f.String("wallet", "wallet.json", "wallet file")
	url := f.String("url", "http://127.0.0.1:8080", "server (only for open)")
	zone := f.Uint("zone", 0, "home zone number")
	to := f.String("to", "", "receiving account")
	amount := f.String("amount", "", "amount")
	txn := f.String("txn", "", "transaction number")
	hold := f.Duration("for", 10*time.Minute, "how long to reserve the money")
	receipt := f.String("receipt", "", "also save the signed receipt to this file")
	if err := parse(f, args[1:]); err != nil {
		return err
	}
	if args[0] == "open" {
		return openWallet(*file, *url, uint32(*zone))
	}
	b, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	var w Wallet
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}
	seed, err := hex.DecodeString(w.Key)
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("the wallet file is damaged")
	}
	key := ed25519.NewKeyFromSeed(seed)
	c, err := client.Dial(w.URL)
	if err != nil {
		return err
	}
	if c.G.Instance != w.Instance {
		return errors.New("this wallet belongs to a different system")
	}

	o := SignedOrder{Order: Order{Instance: w.Instance, Txn: NewID(c.Now()), Account: w.Account, ValidUntil: c.Now() + 60_000}}
	if *txn != "" {
		if err := o.Txn.UnmarshalText([]byte(*txn)); err != nil {
			return err
		}
	}
	movement := func() error {
		if o.Payee, err = ParseAccountNo(*to); err != nil {
			return err
		}
		o.Safety, o.Code = Standard, CodePayment
		o.Amount, err = ParseMoney(*amount)
		return err
	}
	switch args[0] {
	case "balance":
		b, err := c.Balance(w.Account, key)
		if err != nil {
			return err
		}
		fmt.Printf("Account    %s\nBalance    %s %s\nOn hold    %s\nFees owed  %s at most\nAvailable  %s\n", w.Account,
			Money(b.Balance), c.G.Currency, Money(b.Held), Money(b.Fees), Money(b.Available))
		return nil
	case "statement":
		lines, p, err := c.History(w.Account, key)
		if err != nil {
			return err
		}
		for i := len(lines) - 1; i >= 0; i-- {
			l := lines[i]
			sign := [...]string{" ", "-", "+"}[l.Direction]
			fmt.Printf("%4d  %s  %4d  %s%14s  balance %14s  %s  %s\n", l.Position, time.UnixMilli(l.UTCms).UTC().Format("2006-01-02 15:04:05"),
				l.Code, sign, Money(l.Amount), Money(l.BalanceAfter), l.Corresponding, l.Txn)
		}
		fmt.Printf("Checked: %d entries, unbroken; the first %d are covered by public checkpoint %d\n", len(lines), p.Position, p.Checkpoint.Number)
		return nil
	case "pay":
		o.Op, err = OpPay, movement()
	case "hold":
		o.Op, o.HoldUntil = OpHold, c.Now()+hold.Milliseconds()
		err = movement()
	case "correct":
		o.Op, err = OpPay, movement()
		o.Code, o.Related, o.Txn = CodeCorrection, o.Txn, NewID(c.Now())
	case "commit":
		o.Op = OpCommit
	case "release":
		o.Op = OpRelease
	default:
		return errors.New("unknown wallet command\n" + walletUsage)
	}
	if err != nil {
		return err
	}
	if *txn == "" && args[0] != "pay" && args[0] != "hold" {
		return errors.New("-txn is required")
	}
	o.Sign(0, key)
	r, err := c.Send(&o)
	if err != nil {
		return err
	}
	fmt.Printf("%s, transaction %s\n", r.State, r.Txn)
	if *receipt != "" {
		b, _ := json.MarshalIndent([]*Receipt{r}, "", "  ")
		return os.WriteFile(*receipt, append(b, '\n'), 0o600)
	}
	return nil
}

func openWallet(file, url string, zone uint32) error {
	if _, err := os.Stat(file); err == nil {
		return errors.New(file + " already exists")
	}
	c, err := client.Dial(url)
	if err != nil {
		return err
	}
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	o := OpenOrder(c.G.Instance, k, zone, c.Now())
	r, err := c.Send(&o)
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(Wallet{url, c.G.Instance, r.Account, hex.EncodeToString(k.Seed())}, "", "  ")
	if err := os.WriteFile(file, append(b, '\n'), 0o600); err != nil {
		return err
	}
	fmt.Printf("Account %s, wallet file %s\n", r.Account, file)
	return nil
}

// OpenOrder asks for a new account.
func OpenOrder(instance ID, k ed25519.PrivateKey, zone uint32, now int64) SignedOrder {
	o := SignedOrder{Order: Order{Op: OpOpen, Instance: instance, Txn: NewID(now), Zone: zone,
		ValidUntil: now + 60_000, PublicKey: node.Public(k)}}
	o.Sign(0, k)
	return o
}
