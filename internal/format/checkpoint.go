package format

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"slices"
)

// Checkpoint is a signed fingerprint of a whole shard at one moment.
type Checkpoint struct {
	Shard     uint32 `json:"shard"`
	Number    uint64 `json:"number"`
	UTCms     int64  `json:"utc_ms"`
	Batch     uint64 `json:"batch"` // last batch covered
	BatchHash Hash   `json:"batch_hash"`
	Root      Hash   `json:"root"`
	Previous  Hash   `json:"previous"`
	Operator  Sig    `json:"operator_signature"`
}

// Hash covers everything except the signature.
func (c *Checkpoint) Hash() Hash {
	b := make([]byte, 0, 140)
	b = append(b, "CBCP1"...)
	b = binary.BigEndian.AppendUint32(b, c.Shard)
	b = binary.BigEndian.AppendUint64(b, c.Number)
	b = binary.BigEndian.AppendUint64(b, uint64(c.UTCms))
	b = binary.BigEndian.AppendUint64(b, c.Batch)
	b = append(b, c.BatchHash[:]...)
	b = append(b, c.Root[:]...)
	b = append(b, c.Previous[:]...)
	return sha256.Sum256(b)
}

func (c *Checkpoint) Sign(k ed25519.PrivateKey) {
	h := c.Hash()
	c.Operator = Sig(ed25519.Sign(k, h[:]))
}

func (c *Checkpoint) SignedBy(key Hash) bool {
	h := c.Hash()
	return ed25519.Verify(key[:], h[:], c.Operator[:])
}

// Leaf is one account's place in the fingerprint.
type Leaf struct {
	Account  AccountNo
	Position uint64
	Last     Hash
}

func (l Leaf) Hash() Hash {
	var b [1 + 16 + 8 + 32]byte
	putAccount(b[1:], l.Account)
	binary.BigEndian.PutUint64(b[17:], l.Position)
	copy(b[25:], l.Last[:])
	return sha256.Sum256(b[:])
}

func nodeHash(l, r Hash) Hash {
	var b [65]byte
	b[0] = 1
	copy(b[1:], l[:])
	copy(b[33:], r[:])
	return sha256.Sum256(b[:])
}

// Tree is the fingerprint of all accounts, sorted by account number.
type Tree struct {
	Leaves []Leaf
	levels [][]Hash
}

// NewTree sorts the leaves in place and builds the tree.
func NewTree(leaves []Leaf) *Tree {
	slices.SortFunc(leaves, func(a, b Leaf) int {
		if a.Account < b.Account {
			return -1
		}
		return 1
	})
	level := make([]Hash, len(leaves))
	for i, l := range leaves {
		level[i] = l.Hash()
	}
	t := &Tree{Leaves: leaves, levels: [][]Hash{level}}
	for len(level) > 1 {
		next := make([]Hash, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 == len(level) {
				next = append(next, level[i]) // no partner: moves up unchanged
			} else {
				next = append(next, nodeHash(level[i], level[i+1]))
			}
		}
		t.levels = append(t.levels, next)
		level = next
	}
	return t
}

func (t *Tree) Root() Hash {
	top := t.levels[len(t.levels)-1]
	if len(top) == 0 {
		return Hash{}
	}
	return top[0]
}

// Step is one level of a proof. Left says the partner stands on the left.
type Step struct {
	Hash Hash `json:"hash"`
	Left bool `json:"left"`
}

// Prove shows that one account is part of the fingerprint.
func (t *Tree) Prove(a AccountNo) (Leaf, []Step, bool) {
	i, ok := slices.BinarySearchFunc(t.Leaves, a, func(l Leaf, a AccountNo) int {
		switch {
		case l.Account < a:
			return -1
		case l.Account > a:
			return 1
		}
		return 0
	})
	if !ok {
		return Leaf{}, nil, false
	}
	leaf := t.Leaves[i]
	steps := []Step{}
	for _, level := range t.levels[:len(t.levels)-1] {
		if p := i ^ 1; p < len(level) {
			steps = append(steps, Step{level[p], p < i})
		}
		i /= 2
	}
	return leaf, steps, true
}

// CheckProof recomputes the root from one leaf.
func CheckProof(l Leaf, steps []Step, root Hash) bool {
	h := l.Hash()
	for _, s := range steps {
		if s.Left {
			h = nodeHash(s.Hash, h)
		} else {
			h = nodeHash(h, s.Hash)
		}
	}
	return h == root
}
