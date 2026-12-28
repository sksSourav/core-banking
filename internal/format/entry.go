// Package format holds the byte layouts of book appendix B and nothing else.
// The ledger core and the audit program share this package, and only this one.
package format

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
)

const (
	EntrySize     = 256
	FormatVersion = 1

	Debit  = 1
	Credit = 2

	Standard = 1
	Global   = 2

	Micros = 1_000_000 // one currency unit
)

// Transaction codes from book appendix C that version 0.1 uses.
const (
	CodePayment    = 1000
	CodeCorrection = 1010
	CodeDailyFee   = 1020
	CodeIssue      = 1040
	CodeBurn       = 1050
	CodeOpened     = 5000
	CodeLinked     = 5100 // customer linked to account
	CodeChanged    = 5110 // customer link changed
	CodeGuardian   = 5120 // guardian appointed or replaced
)

// MarkCodes are the codes that the customer layer may leave in an account.
var MarkCodes = map[uint32]bool{CodeLinked: true, CodeChanged: true, CodeGuardian: true}

// PaymentCodes are the codes an account holder may choose for a payment.
var PaymentCodes = map[uint32]string{
	1000: "Payment", 1100: "Salary", 1110: "Loan paid out", 1120: "Loan repayment",
	1130: "Interest", 1200: "Combining sub-accounts", 1210: "Earnings of an open server",
	1220: "Currency exchange",
}

// ID is a 16-byte transaction number.
type ID [16]byte

func (i ID) String() string { return hex.EncodeToString(i[:]) }
func (i ID) IsZero() bool   { return i == ID{} }

func (i ID) MarshalText() ([]byte, error) { return []byte(i.String()), nil }
func (i *ID) UnmarshalText(b []byte) error {
	return unhex(i[:], b, "a transaction number is 32 hex characters")
}

// Hash is a SHA-256 value; it also holds 32-byte public keys.
type Hash [32]byte

func (h Hash) String() string               { return hex.EncodeToString(h[:]) }
func (h Hash) MarshalText() ([]byte, error) { return []byte(h.String()), nil }
func (h *Hash) UnmarshalText(b []byte) error {
	return unhex(h[:], b, "a hash or public key is 64 hex characters")
}

// Sig is an Ed25519 signature.
type Sig [64]byte

func (s Sig) MarshalText() ([]byte, error) { return []byte(hex.EncodeToString(s[:])), nil }
func (s *Sig) UnmarshalText(b []byte) error {
	return unhex(s[:], b, "a signature is 128 hex characters")
}

func unhex(dst, src []byte, msg string) error {
	if len(src) == 0 {
		clear(dst)
		return nil
	}
	if len(src) != 2*len(dst) {
		return errors.New(msg)
	}
	if _, err := hex.Decode(dst, src); err != nil {
		return errors.New(msg)
	}
	return nil
}

// Entry is one permanent line in an account's ledger.
type Entry struct {
	Txn           ID
	Account       AccountNo
	Corresponding AccountNo
	Related       ID
	Position      uint64
	UTCms         int64
	Amount        int64
	BalanceAfter  int64
	FeeReserved   int64
	Code          uint32
	FeeTable      uint32
	Direction     uint8
	Safety        uint8
	Narration     Hash
	Previous      Hash
}

// Encode writes the 256 bytes and returns the entry hash.
func (e *Entry) Encode(b *[EntrySize]byte) Hash {
	be := binary.BigEndian
	copy(b[0:], e.Txn[:])
	putAccount(b[16:], e.Account)
	putAccount(b[32:], e.Corresponding)
	copy(b[48:], e.Related[:])
	be.PutUint64(b[64:], e.Position)
	be.PutUint64(b[72:], uint64(e.UTCms))
	be.PutUint64(b[80:], uint64(e.Amount))
	be.PutUint64(b[88:], uint64(e.BalanceAfter))
	be.PutUint64(b[96:], uint64(e.FeeReserved))
	be.PutUint32(b[104:], e.Code)
	be.PutUint32(b[108:], e.FeeTable)
	b[112], b[113] = e.Direction, e.Safety
	be.PutUint16(b[114:], FormatVersion)
	clear(b[116:160])
	copy(b[160:], e.Narration[:])
	copy(b[192:], e.Previous[:])
	h := Hash(sha256.Sum256(b[:224]))
	copy(b[224:], h[:])
	return h
}

// DecodeEntry reads 256 bytes and checks the entry's own hash.
func DecodeEntry(b []byte) (e Entry, h Hash, err error) {
	if len(b) != EntrySize {
		return e, h, errors.New("an entry is 256 bytes")
	}
	h = sha256.Sum256(b[:224])
	if h != Hash(b[224:256]) {
		return e, h, errors.New("entry hash does not match its content")
	}
	be := binary.BigEndian
	if be.Uint16(b[114:]) != FormatVersion {
		return e, h, errors.New("unknown entry format version")
	}
	for _, c := range b[116:160] {
		if c != 0 {
			return e, h, errors.New("reserved bytes must be zero")
		}
	}
	if e.Account, err = getAccount(b[16:32]); err != nil {
		return e, h, err
	}
	if e.Corresponding, err = getAccount(b[32:48]); err != nil {
		return e, h, err
	}
	e.Txn, e.Related = ID(b[0:16]), ID(b[48:64])
	e.Position = be.Uint64(b[64:])
	e.UTCms = int64(be.Uint64(b[72:]))
	e.Amount = int64(be.Uint64(b[80:]))
	e.BalanceAfter = int64(be.Uint64(b[88:]))
	e.FeeReserved = int64(be.Uint64(b[96:]))
	e.Code, e.FeeTable = be.Uint32(b[104:]), be.Uint32(b[108:])
	e.Direction, e.Safety = b[112], b[113]
	e.Narration, e.Previous = Hash(b[160:192]), Hash(b[192:224])
	return e, h, nil
}
