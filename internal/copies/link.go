package copies

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/gob"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"time"

	. "corebank/internal/format"
	"corebank/internal/node"
)

// The servers talk over TLS 1.3. Each side shows its key, and the other side
// compares it with copies.json. No outside certificate company is involved.

const (
	messagePath = "/copies/message"
	maxMessage  = 64 << 20
)

type link struct {
	cfg    *Config
	client *http.Client
	server *http.Server
}

func newLink(cfg *Config, key ed25519.PrivateKey) (*link, error) {
	if Hash(key.Public().(ed25519.PublicKey)) != cfg.Servers[cfg.Self-1].Key {
		return nil, errors.New("keys/server.key does not belong to this server in copies.json")
	}
	t := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(0, 0), NotAfter: time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC)}
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
	if err != nil {
		return nil, err
	}
	l := &link{cfg: cfg}
	base := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		ClientAuth:   tls.RequireAnyClientCert,
		// The usual check asks a certificate company. We compare the key instead,
		// in VerifyConnection, which always runs.
		InsecureSkipVerify: true,
		VerifyConnection: func(s tls.ConnectionState) error {
			if l.who(&s) == 0 {
				return errors.New("this key is not in copies.json")
			}
			return nil
		},
	}
	l.server = &http.Server{TLSConfig: base, MaxHeaderBytes: 16 << 10, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 5 * time.Minute}
	l.client = &http.Client{Transport: &http.Transport{
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     time.Minute,
		// The host name in the address is the number of the server.
		DialTLSContext: func(ctx context.Context, _, host string) (net.Conn, error) {
			to := l.byHost(host)
			if to == nil {
				return nil, errors.New("unknown server")
			}
			c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", to.Addr)
			if err != nil {
				return nil, err
			}
			conf := base.Clone()
			conf.VerifyConnection = func(s tls.ConnectionState) error {
				if l.who(&s) != to.ID {
					return errors.New("the server at this address has another key")
				}
				return nil
			}
			t := tls.Client(c, conf)
			if err := t.HandshakeContext(ctx); err != nil {
				c.Close()
				return nil, err
			}
			return t, nil
		},
	}}
	return l, nil
}

// who gives the number of the server on the other side, or 0.
func (l *link) who(s *tls.ConnectionState) int {
	if len(s.PeerCertificates) == 0 {
		return 0
	}
	k, ok := s.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok {
		return 0
	}
	for _, x := range l.cfg.Servers {
		if Hash(k) == x.Key {
			return x.ID
		}
	}
	return 0
}

func host(id int) string { return "server-" + string(rune('0'+id/10)) + string(rune('0'+id%10)) }

func (l *link) byHost(addr string) *Server {
	h, _, _ := net.SplitHostPort(addr)
	for i := range l.cfg.Servers {
		if host(l.cfg.Servers[i].ID) == h {
			return &l.cfg.Servers[i]
		}
	}
	return nil
}

// call sends a message to another server and waits for the answer.
func (l *link) call(ctx context.Context, to int, m *node.Message) (*node.Message, error) {
	var b bytes.Buffer
	if err := gob.NewEncoder(&b).Encode(m); err != nil {
		return nil, err
	}
	q, err := http.NewRequestWithContext(ctx, "POST", "https://"+host(to)+messagePath, &b)
	if err != nil {
		return nil, err
	}
	p, err := l.client.Do(q)
	if err != nil {
		return nil, err
	}
	defer p.Body.Close()
	if p.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(p.Body, 1<<10))
		return nil, errors.New(p.Status)
	}
	var r node.Message
	if err := gob.NewDecoder(io.LimitReader(p.Body, maxMessage)).Decode(&r); err != nil {
		return nil, err
	}
	io.Copy(io.Discard, io.LimitReader(p.Body, 1<<10)) // so that the connection can be used again
	return &r, nil
}

// handler answers the other servers. What is not a message is a request that a
// person sent to a server that does not lead; inner answers it.
func (l *link) handler(n func() *node.Node, inner http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != messagePath {
			inner.ServeHTTP(w, r)
			return
		}
		var m node.Message
		if r.Method != "POST" || gob.NewDecoder(http.MaxBytesReader(w, r.Body, maxMessage)).Decode(&m) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m.From = l.who(r.TLS) // the key counts, not what the message says
		a, err := n().Receive(r.Context(), &m)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		gob.NewEncoder(w).Encode(a)
	})
}

// forward passes a person's request to the leader over the same connection.
func (l *link) forward(w http.ResponseWriter, r *http.Request, leader int, failed func(http.ResponseWriter)) {
	p := httputil.ReverseProxy{
		Transport: l.client.Transport,
		Rewrite: func(q *httputil.ProxyRequest) {
			q.Out.URL.Scheme, q.Out.URL.Host, q.Out.Host = "https", host(leader), ""
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) { failed(w) },
	}
	p.ServeHTTP(w, r)
}
