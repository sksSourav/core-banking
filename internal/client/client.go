// Package client is what a wallet, a fee server or a witness uses to talk to a
// server. It checks everything the server says that can be checked.
package client

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"corebank/internal/api"
	. "corebank/internal/format"
)

// Client talks to one server.
type Client struct {
	URL  string
	HTTP *http.Client
	G    Genesis
	Now  func() int64
}

// Dial reads the server's public information.
func Dial(url string) (*Client, error) {
	c := &Client{URL: url, HTTP: &http.Client{Timeout: 30 * time.Second}, Now: func() int64 { return time.Now().UnixMilli() }}
	i, err := c.Info()
	if err != nil {
		return nil, err
	}
	c.G = i.Genesis
	return c, nil
}

func (c *Client) do(method, path string, body, out any, head map[string]string) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	q, err := http.NewRequest(method, c.URL+path, r)
	if err != nil {
		return err
	}
	for k, v := range head {
		q.Header.Set(k, v)
	}
	p, err := c.HTTP.Do(q)
	if err != nil {
		return err
	}
	defer p.Body.Close()
	b, err := io.ReadAll(p.Body)
	if err != nil {
		return err
	}
	if p.StatusCode != http.StatusOK {
		var f api.Failure
		if json.Unmarshal(b, &f) == nil && f.Code != "" {
			return fmt.Errorf("%s (%s)", f.Text, f.Code)
		}
		return errors.New(p.Status)
	}
	return json.Unmarshal(b, out)
}

func (c *Client) Info() (i api.Info, err error) { return i, c.do("GET", "/v1/info", nil, &i, nil) }

// Send submits a signed order and checks the receipt.
func (c *Client) Send(o *SignedOrder) (*Receipt, error) {
	var r Receipt
	if err := c.do("POST", "/v1/orders", o, &r, nil); err != nil {
		return nil, err
	}
	if r.Txn != o.Txn || r.Order != o.Digest() || !r.SignedBy(c.G.OperatorKey) {
		return nil, errors.New("the server's receipt is not valid for this order")
	}
	return &r, nil
}

// SendFees hands in one fee server's results.
func (c *Client) SendFees(list []SignedOrder) (a api.FeeAnswer, err error) {
	for len(list) > 0 && err == nil {
		n := min(len(list), 2000)
		var x api.FeeAnswer
		err = c.do("POST", "/v1/fees", list[:n], &x, nil)
		a.Posted, a.Waiting, a.Differs, a.Refused = a.Posted+x.Posted, a.Waiting+x.Waiting, a.Differs+x.Differs, a.Refused+x.Refused
		list = list[n:]
	}
	return a, err
}

func (c *Client) Checkpoints(from uint64) (cps []Checkpoint, err error) {
	return cps, c.do("GET", "/v1/checkpoints?from="+strconv.FormatUint(from, 10), nil, &cps, nil)
}

func (c *Client) read(a AccountNo, k ed25519.PrivateKey, path string, out any) error {
	t := c.Now()
	sig, _ := Sig(ed25519.Sign(k, ReadRequest(c.G.Instance, a, t))).MarshalText()
	return c.do("GET", "/v1/accounts/"+a.String()+path, nil, out,
		map[string]string{"X-Time": strconv.FormatInt(t, 10), "X-Signature": string(sig)})
}

func (c *Client) Balance(a AccountNo, k ed25519.PrivateKey) (b api.Balance, err error) {
	return b, c.read(a, k, "", &b)
}

// History reads an account's whole history, newest first, and checks every
// hash, every balance and the link to the operator's public checkpoint.
func (c *Client) History(a AccountNo, k ed25519.PrivateKey) (lines []api.Line, p api.Proof, err error) {
	if err = c.read(a, k, "/proof", &p); err != nil {
		return nil, p, err
	}
	for before := uint64(0); ; {
		var page []api.Line
		if err = c.read(a, k, "/entries?before="+strconv.FormatUint(before, 10), &page); err != nil {
			return nil, p, err
		}
		lines = append(lines, page...)
		if len(page) == 0 || page[len(page)-1].Position <= 1 {
			break
		}
		before = page[len(page)-1].Position
	}
	return lines, p, c.check(a, lines, p)
}

func (c *Client) check(a AccountNo, lines []api.Line, p api.Proof) error {
	var last Hash
	var balance int64
	var buf [EntrySize]byte
	sealed := p.Position == 0
	for i := len(lines) - 1; i >= 0; i-- {
		l := lines[i]
		e := l.Entry(a)
		switch e.Direction {
		case Debit:
			balance -= e.Amount
		case Credit:
			balance += e.Amount
		}
		if e.Encode(&buf) != l.Hash || e.Previous != last || e.Position != uint64(len(lines)-i) || e.BalanceAfter != balance {
			return fmt.Errorf("the history is not consistent at position %d", e.Position)
		}
		last = l.Hash
		if e.Position == p.Position {
			sealed = last == p.Last
		}
	}
	if !sealed || !p.Checkpoint.SignedBy(c.G.OperatorKey) ||
		!CheckProof(Leaf{Account: a, Position: p.Position, Last: p.Last}, p.Steps, p.Checkpoint.Root) {
		return errors.New("the history does not match the public checkpoint")
	}
	return nil
}
