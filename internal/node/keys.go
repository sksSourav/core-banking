package node

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	. "corebank/internal/format"
)

// KeyNames are the keys that "init" creates. A running server needs only
// "operator"; the others belong to other people on other machines.
var KeyNames = []string{"operator", "issuer1", "issuer2", "court", "fee1", "fee2", "customers"}

// Public gives the public half of a key.
func Public(k ed25519.PrivateKey) Hash { return Hash(k.Public().(ed25519.PublicKey)) }

// SaveKey writes a new key file and never replaces an old one.
func SaveKey(path string, k ed25519.PrivateKey) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(f, hex.EncodeToString(k.Seed())); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// LoadKey reads a key file.
func LoadKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New(path + " is not a key file")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// DefaultFees is an example table. Every number in it is illustrative.
func DefaultFees() FeeTable {
	return FeeTable{
		Version: 1, Maximum: 100, Shared: 2,
		Zones: []string{"North", "South", "Island"},
		Km:    [][]int64{{0, 400, 6000}, {400, 0, 5800}, {6000, 5800, 0}},
		Bands: []Band{
			{MaxKm: 50, Latency: 1, Processing: 1, Energy: 1, Staff: 32},
			{MaxKm: 1000, Latency: 5, Processing: 1, Energy: 2, Staff: 32},
			{MaxKm: 5000, Latency: 30, Processing: 1, Energy: 10, Staff: 32},
		},
	}
}

// Files of a data folder.
func LogPath(dir string) string        { return filepath.Join(dir, "ledger") }
func indexDir(dir string) string       { return filepath.Join(dir, "index") }
func snapshotDir(dir string) string    { return filepath.Join(dir, "snapshots") }
func CheckpointPath(dir string) string { return filepath.Join(dir, "checkpoints.jsonl") }
func KeyPath(dir, name string) string  { return filepath.Join(dir, "keys", name+".key") }
func genesisPath(dir string) string    { return filepath.Join(dir, "genesis.json") }
func LogsDir(dir string) string        { return filepath.Join(dir, "logs") }
