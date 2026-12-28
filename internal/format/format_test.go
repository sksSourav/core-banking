package format

import (
	"crypto/sha256"
	"testing"
)

// The test example printed in book appendix B.
func TestBookExample(t *testing.T) {
	var txn ID
	if err := txn.UnmarshalText([]byte("0193f5e0c4007a11b2c3d4e5f6071829")); err != nil {
		t.Fatal(err)
	}
	e := Entry{Txn: txn, Account: 4821773019562088, Corresponding: 7305916482031749, Position: 1,
		UTCms: 1798329600000, Amount: 25_000_000, BalanceAfter: 75_000_000, FeeReserved: 50,
		Code: 1000, FeeTable: 1, Direction: Debit, Safety: Standard,
		Narration: sha256.Sum256([]byte("example narration ciphertext"))}
	var b [EntrySize]byte
	if h := e.Encode(&b).String(); h != "6bb3591c218eea93f98bd3b27e9bd60e9a34e071ba08b4cce525f7c3e0e3d1a4" {
		t.Fatal("debit", h)
	}
	if back, _, err := DecodeEntry(b[:]); err != nil || back != e {
		t.Fatal("round trip", err)
	}
	e.Account, e.Corresponding = e.Corresponding, e.Account
	e.BalanceAfter, e.Direction = 25_000_000, Credit
	if h := e.Encode(&b).String(); h != "54dc730000ecaf8a19167f48d80395313810c8096d4971e708bd0e462779d917" {
		t.Fatal("credit", h)
	}
	for i := range b {
		b[i] ^= 1
		if _, _, err := DecodeEntry(b[:]); err == nil {
			t.Fatalf("a change in byte %d was not seen", i)
		}
		b[i] ^= 1
	}
}

func TestCheckDigits(t *testing.T) {
	a := MakeAccountNo(48217730195620)
	if a != 4821773019562088 {
		t.Fatal(a)
	}
	s := []byte(a.String())
	for i := range s {
		old := s[i]
		for c := byte('0'); c <= '9'; c++ {
			s[i] = c
			if _, err := ParseAccountNo(string(s)); (err == nil) != (c == old) {
				t.Fatalf("wrong digit at %d not caught", i)
			}
		}
		s[i] = old
		if i > 0 && s[i] != s[i-1] {
			s[i], s[i-1] = s[i-1], s[i]
			if _, err := ParseAccountNo(string(s)); err == nil {
				t.Fatalf("swap at %d not caught", i)
			}
			s[i], s[i-1] = s[i-1], s[i]
		}
	}
}

func TestProofs(t *testing.T) {
	for n := 1; n < 40; n++ {
		var ls []Leaf
		for i := range n {
			ls = append(ls, Leaf{MakeAccountNo(uint64(i*7919 + 5)), uint64(i), Hash{byte(i)}})
		}
		tr := NewTree(ls)
		for _, l := range ls {
			got, steps, ok := tr.Prove(l.Account)
			if !ok || got != l || !CheckProof(l, steps, tr.Root()) {
				t.Fatal("proof fails", n)
			}
			l.Position++
			if CheckProof(l, steps, tr.Root()) {
				t.Fatal("false proof accepted")
			}
		}
	}
}
