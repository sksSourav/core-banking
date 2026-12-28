package format

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
)

// Receipt is the operator's signed promise that an order is in the ledger. If
// the ledger does not hold the entries it names, the receipt proves it.
type Receipt struct {
	Txn     ID        `json:"txn"`
	Order   Hash      `json:"order_hash"`
	State   string    `json:"state"`
	UTCms   int64     `json:"utc_ms"`
	Account AccountNo `json:"account"`
	Entries [2]Hash   `json:"entry_hashes"` // debit and credit
	Sig     Sig       `json:"operator_signature"`

	Repeated bool `json:"-"` // this answers a second sending of the same order
}

func (r *Receipt) hash() []byte {
	b := append([]byte("CBRC1"), r.Txn[:]...)
	b = append(b, r.Order[:]...)
	b = append(b, byte(len(r.State)))
	b = append(b, r.State...)
	b = binary.BigEndian.AppendUint64(b, uint64(r.UTCms))
	b = binary.BigEndian.AppendUint64(b, uint64(r.Account))
	b = append(b, r.Entries[0][:]...)
	b = append(b, r.Entries[1][:]...)
	h := sha256.Sum256(b)
	return h[:]
}

func (r *Receipt) Sign(k ed25519.PrivateKey) { r.Sig = Sig(ed25519.Sign(k, r.hash())) }

func (r *Receipt) SignedBy(key Hash) bool { return ed25519.Verify(key[:], r.hash(), r.Sig[:]) }

// ReadRequest is what a holder signs to see their own account.
func ReadRequest(instance ID, a AccountNo, utcMs int64) []byte {
	b := append([]byte("CBRD1"), instance[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(a))
	return binary.BigEndian.AppendUint64(b, uint64(utcMs))
}
