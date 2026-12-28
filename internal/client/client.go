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
	"strings"
	"sync/atomic"
	"time"

	"corebank/internal/api"
	. "corebank/internal/format"
)

const patience = 15 * time.Second

// Client talks to one server, or to a group of servers with the same ledger.
type Client struct {
	URLs []string
	HTTP *http.Client
	G    Genesis
	Now  func() int64
	// Patience is how long to go on with the next server when one does not
	// answer. Sending the same signed order again is safe: it is paid only once.
	Patience time.Duration

	at atomic.Uint32 // the server that answered last
}

// Dial reads the server's public information. url may name several servers, with
// commas between them.
func Dial(url string) (*Client, error) {
	c := &Client{URLs: strings.Split(url, ","), HTTP: &http.Client{Timeout: 30 * time.Second}, Now: func() int64 { return time.Now().UnixMilli() }}
	if len(c.URLs) > 1 {
		c.Patience = patience
	}
	i, err := c.Info()
	if err != nil {
		return nil, err
	}
	c.G = i.Genesis
	if len(i.Copies) > 1 { // when one of them fails, the others choose a new leader
		c.Patience = patience
	}
	return c, nil
}

// Refused is a refusal by the server.
type Refused struct{ Code, Text string }

func (r *Refused) Error() string { return fmt.Sprintf("%s (%s)", r.Text, r.Code) }

// Final reports whether the server has looked at an order and will never carry it
// out. After any other error, the same order may still be, or become, done.
func Final(err error) bool {
	var r *Refused
	if !errors.As(err, &r) {
		return false
	}
	switch r.Code {
	case "no_leader", "unknown_outcome", "stopped", "busy", "internal", "unreadable":
		return false
	}
	return true
}

// errAgain means that another server, or a later moment, can bring an answer.
type errAgain struct{ error }

func (c *Client) do(method, path string, body, out any, head map[string]string) error {
	var b []byte
	if body != nil {
		var err error
		if b, err = json.Marshal(body); err != nil {
			return err
		}
	}
	for end, i := time.Now().Add(c.Patience), 1; ; i++ {
		at := c.at.Load()
		err := c.once(c.URLs[int(at)%len(c.URLs)], method, path, b, out, head)
		again, ok := err.(errAgain)
		if !ok {
			return err
		}
		c.at.CompareAndSwap(at, at+1)
		if i >= len(c.URLs) {
			if time.Now().After(end) {
				return again.error
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}

func (c *Client) once(url, method, path string, body []byte, out any, head map[string]string) error {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	q, err := http.NewRequest(method, url+path, r)
	if err != nil {
		return err
	}
	for k, v := range head {
		q.Header.Set(k, v)
	}
	p, err := c.HTTP.Do(q)
	if err != nil {
		return errAgain{err}
	}
	defer p.Body.Close()
	b, err := io.ReadAll(p.Body)
	if err != nil {
		return errAgain{err}
	}
	if p.StatusCode != http.StatusOK {
		var f api.Failure
		if json.Unmarshal(b, &f) == nil && f.Code != "" {
			err = &Refused{f.Code, f.Text}
			if p.StatusCode == http.StatusServiceUnavailable {
				err = errAgain{err}
			}
			return err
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
	for from := int64(0); ; {
		var page api.Page
		if err = c.read(a, k, "/entries?from="+strconv.FormatInt(from, 10), &page); err != nil {
			return nil, p, err
		}
		lines = append(lines, page.Lines...)
		if from = page.Next; from == 0 {
			break
		}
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
