// Package copies runs one server of a group that keeps the same ledger: it
// connects the servers with each other and opens the node again when needed.
package copies

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	. "corebank/internal/format"
	"corebank/internal/node"
)

// Server is one member of the group. The list is public; it holds no secrets.
type Server struct {
	ID   int    `json:"server"`
	Addr string `json:"address"` // where the other servers reach it
	Key  Hash   `json:"key"`     // it must prove that it has the private half
}

// Config is the file copies.json in the data folder of each server.
type Config struct {
	Self    int      `json:"self"`
	Servers []Server `json:"servers"`
}

func configPath(dir string) string { return filepath.Join(dir, "copies.json") }

// Load reads copies.json. Without the file the system runs on one server.
func Load(dir string) (*Config, error) {
	b, err := os.ReadFile(configPath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("copies.json: %w", err)
	}
	return &c, c.check()
}

func (c *Config) check() error {
	if len(c.Servers)%2 == 0 || len(c.Servers) < 3 {
		return errors.New("copies.json: the number of servers must be odd, and at least three")
	}
	if c.Self < 1 || c.Self > len(c.Servers) {
		return errors.New("copies.json: \"self\" is not one of the servers")
	}
	keys := map[Hash]bool{}
	for i, s := range c.Servers {
		if s.ID != i+1 || s.Addr == "" || s.Key == (Hash{}) || keys[s.Key] {
			return errors.New("copies.json: the servers must be numbered 1, 2, 3 and so on, each with an address and its own key")
		}
		keys[s.Key] = true
	}
	return nil
}

// Folder is the data folder of one server inside the folder of a new system.
func Folder(dir string, id int) string { return filepath.Join(dir, fmt.Sprintf("server-%d", id)) }

// Create makes one data folder for each address, beside the keys of the system
// in dir. All of them begin with the same first batch.
func Create(dir string, g *Genesis, addrs []string) error {
	operator, err := node.LoadKey(node.KeyPath(dir, "operator"))
	if err != nil {
		return err
	}
	c := Config{}
	for i, a := range addrs {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		c.Servers = append(c.Servers, Server{i + 1, a, Hash(pub)})
		if err := node.InitCopy(Folder(dir, i+1), g, operator, key); err != nil {
			return err
		}
	}
	for i := range addrs {
		c.Self = i + 1
		if err := c.check(); err != nil {
			return err
		}
		b, err := json.MarshalIndent(c, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(configPath(Folder(dir, i+1)), append(b, '\n'), 0o600); err != nil {
			return err
		}
	}
	return nil
}
