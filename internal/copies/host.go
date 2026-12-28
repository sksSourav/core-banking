package copies

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"corebank/internal/node"
)

// Host keeps one node running.
type Host struct {
	dir  string
	opt  node.Options
	link *link

	mu     sync.Mutex
	node   *node.Node
	closed bool
	gone   chan struct{}
}

// Open starts the server in a data folder, alone or as part of its group.
func Open(dir string, opt node.Options) (*Host, error) {
	h := &Host{dir: dir, opt: opt, gone: make(chan struct{})}
	cfg, err := Load(dir)
	if err != nil {
		return nil, err
	}
	if cfg != nil {
		key, err := node.LoadKey(node.KeyPath(dir, "server"))
		if err != nil {
			return nil, err
		}
		if h.link, err = newLink(cfg, key); err != nil {
			return nil, err
		}
		g := node.Group{}
		if opt.Group != nil {
			g = *opt.Group
		}
		g.Self, g.Size = cfg.Self, len(cfg.Servers)
		if g.Call == nil {
			g.Call = h.link.call
		}
		if g.Delay > 0 {
			call := g.Call
			g.Call = func(ctx context.Context, to int, m *node.Message) (*node.Message, error) {
				time.Sleep(g.Delay / 2)
				defer time.Sleep(g.Delay / 2)
				return call(ctx, to, m)
			}
		}
		h.opt.Group = &g
	}
	if h.node, err = node.Open(dir, h.opt); err != nil {
		return nil, err
	}
	go h.watch(h.node)
	return h, nil
}

// Serve lets the other servers in. inner answers requests that they pass on.
func (h *Host) Serve(inner http.Handler) error {
	if h.link == nil {
		return nil
	}
	c := h.link.cfg
	ln, err := net.Listen("tcp", c.Servers[c.Self-1].Addr)
	if err != nil {
		return err
	}
	h.link.server.Handler = h.link.handler(h.Node, inner)
	go h.link.server.ServeTLS(ln, "", "")
	return nil
}

// Forward passes a request to the leader. It is nil without other servers.
func (h *Host) Forward() func(w http.ResponseWriter, r *http.Request, leader int, failed func(http.ResponseWriter)) {
	if h.link == nil {
		return nil
	}
	return h.link.forward
}

// Node is the node that runs now.
func (h *Host) Node() *node.Node {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.node
}

// watch opens the node again after it removed a batch that was never confirmed.
func (h *Host) watch(n *node.Node) {
	defer close(h.gone)
	for {
		<-n.Done()
		if !errors.Is(n.Err(), node.ErrReopen) {
			return
		}
		n.Close()
		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			return
		}
		next, err := node.Open(h.dir, h.opt)
		if err != nil {
			h.mu.Unlock()
			return // the log file says why; the server answers that it is stopped
		}
		h.node, n = next, next
		h.mu.Unlock()
	}
}

func (h *Host) Close() { h.end((*node.Node).Close) }

// Kill drops everything at once, like a crash. Only for tests.
func (h *Host) Kill() { h.end((*node.Node).Kill) }

func (h *Host) end(how func(*node.Node)) {
	h.mu.Lock()
	h.closed = true
	n := h.node
	h.mu.Unlock()
	how(n)
	<-h.gone
	if h.link != nil {
		h.link.server.Close()
		h.link.client.CloseIdleConnections()
	}
}
