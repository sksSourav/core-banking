package copies

import (
	"context"
	"crypto/ed25519"
	"net"
	"net/http"
	"testing"
	"time"

	. "corebank/internal/format"
	"corebank/internal/node"
)

// Only a server whose key is in copies.json can speak to a server, and each
// server also checks whom it is speaking to.
func TestStranger(t *testing.T) {
	var keys []ed25519.PrivateKey
	c := Config{Self: 1}
	for i := range 3 {
		pub, k, _ := ed25519.GenerateKey(nil)
		keys = append(keys, k)
		c.Servers = append(c.Servers, Server{i + 1, "", Hash(pub)})
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	for i := range c.Servers {
		c.Servers[i].Addr = ln.Addr().String() // server 1 answers at every address
	}
	dir := t.TempDir()
	g, err := node.Init(dir, "TST", node.DefaultFees(), Micros, time.Now().UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	n, err := node.Open(dir, node.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	one, err := newLink(&c, keys[0])
	if err != nil {
		t.Fatal(err)
	}
	inner := http.NotFoundHandler()
	one.server.Handler = one.handler(func() *node.Node { return n }, inner)
	go one.server.ServeTLS(ln, "", "")
	defer one.server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	m := &node.Message{Kind: node.AskVote, From: 3, Instance: g.Instance}
	member := c
	member.Self = 2
	two, err := newLink(&member, keys[1])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := two.call(ctx, 1, m); err != nil {
		t.Error("a member was refused:", err)
	}
	if _, err := two.call(ctx, 3, m); err == nil {
		t.Error("server 1 was taken for server 3")
	}
	if _, err := newLink(&member, keys[2]); err == nil {
		t.Error("a server started with the key of another one")
	}
	pub, k, _ := ed25519.GenerateKey(nil)
	fake := Config{Self: 2, Servers: append([]Server{}, c.Servers...)}
	fake.Servers[1].Key = Hash(pub)
	stranger, err := newLink(&fake, k)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stranger.call(ctx, 1, m); err == nil {
		t.Error("a stranger could speak to a server")
	}
}
