package customers

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"corebank/internal/api"
	"corebank/internal/client"
	. "corebank/internal/format"
	"corebank/internal/logs"
)

// Handler is the only door of this layer. Every request is signed.
func (s *Service) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /v1/requests", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		fail := func(status int, code, text string) {
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(api.Failure{Code: code, Text: text})
		}
		var q Signed
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&q) != nil {
			fail(http.StatusBadRequest, "unreadable", "the request is not valid JSON for this address")
			return
		}
		a, err := s.Do(&q)
		var e *Error
		switch {
		case err == nil:
			json.NewEncoder(w).Encode(a)
		case !errors.As(err, &e):
			s.log.Write(logs.Critical, "A3012", "", nil)
			fail(http.StatusInternalServerError, "internal", "internal error")
		case e == ErrWaiting:
			fail(http.StatusServiceUnavailable, e.Code, e.Text)
		case e == ErrSignature:
			fail(http.StatusUnauthorized, e.Code, e.Text)
		default:
			fail(http.StatusUnprocessableEntity, e.Code, e.Text)
		}
	})
	return m
}

// Client is what an app uses to talk to this layer.
type Client struct {
	URL  string
	Core *client.Client
	Key  ed25519.PrivateKey
}

// Ask signs and sends a request. When the answer does not come, it sends exactly
// the same request again.
func (c *Client) Ask(r Request) (*Answer, error) {
	if r.No.IsZero() {
		r.No = NewID(c.Core.Now())
	}
	q, err := Sign(c.Core.G.Instance, &r, c.Key)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(q)
	if err != nil {
		return nil, err
	}
	for end := time.Now().Add(15 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		a, again, err := c.once(b)
		if err == nil || !again || time.Now().After(end) {
			return a, err
		}
	}
}

func (c *Client) once(body []byte) (a *Answer, again bool, err error) {
	h := http.Client{Timeout: 30 * time.Second}
	p, err := h.Post(c.URL+"/v1/requests", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, true, err
	}
	defer p.Body.Close()
	b, err := io.ReadAll(io.LimitReader(p.Body, 1<<20))
	if err != nil {
		return nil, true, err
	}
	if p.StatusCode != http.StatusOK {
		var f api.Failure
		if json.Unmarshal(b, &f) != nil || f.Code == "" {
			return nil, p.StatusCode >= 500, errors.New(p.Status)
		}
		return nil, p.StatusCode == http.StatusServiceUnavailable, &client.Refused{Code: f.Code, Text: f.Text}
	}
	a = new(Answer)
	return a, false, json.Unmarshal(b, a)
}

// OpenAccount opens an account for a customer. account is the new account's own
// key; with it, and only with it, the money can be spent.
func (c *Client) OpenAccount(customer ID, account ed25519.PrivateKey, zone uint32) (*Answer, error) {
	now := c.Core.Now()
	o := &SignedOrder{Order: Order{Op: OpOpen, Instance: c.Core.G.Instance, Txn: NewID(now), Zone: zone,
		ValidUntil: now + 9*60_000, PublicKey: Hash(account.Public().(ed25519.PublicKey))}}
	o.Sign(0, account)
	a, err := c.Ask(Request{Action: "open", Customer: customer, Order: o,
		OrderSig: Sig(ed25519.Sign(account, OwnerProof(o.Instance, customer, o.Txn)))})
	if err == nil && (a.Receipt == nil || a.Receipt.Order != o.Digest() || a.Receipt.Account != a.Account || !a.Receipt.SignedBy(c.Core.G.OperatorKey)) {
		return nil, errors.New("the receipt is not valid for this order")
	}
	return a, err
}
