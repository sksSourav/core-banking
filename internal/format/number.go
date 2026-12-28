package format

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// A transaction number holds the time it was made (UUID version 7: 48 bits of
// UTC milliseconds, then random bits). The core accepts a number only for a few
// minutes. After that it can never be used for the first time, so the core can
// forget it and still never apply one number twice.
const (
	NumberPastMs   = 10 * 60_000 // how old a new number may be
	NumberFutureMs = 60_000      // for clocks that run ahead

	// RememberMs is how long a finished number must stay in memory.
	RememberMs = NumberPastMs + NumberFutureMs
)

// NewID gives a new transaction number.
func NewID(nowMs int64) (id ID) {
	rand.Read(id[:])
	id.stamp(nowMs, 7)
	return id
}

func (i *ID) stamp(ms int64, version byte) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(ms))
	copy(i[:6], b[2:])
	i[6] = version<<4 | i[6]&0x0f
	i[8] = 0x80 | i[8]&0x3f
}

// Time is the UTC millisecond in the number.
func (i ID) Time() int64 {
	return int64(binary.BigEndian.Uint64(i[:8]) >> 16)
}

// Fresh reports whether the number may be used for the first time at now.
func (i ID) Fresh(now int64) bool {
	t := i.Time()
	return i[6]>>4 == 7 && i[8]>>6 == 2 && t >= now-NumberPastMs && t <= now+NumberFutureMs
}

// FeeTxn gives the only transaction number a fee for this account and day can
// have. It is version 8, so no holder can choose it for something else.
func FeeTxn(instance ID, a AccountNo, day int64) (id ID) {
	var b [6 + 16 + 16 + 8]byte
	copy(b[:], "CBFEE1")
	copy(b[6:], instance[:])
	putAccount(b[22:], a)
	binary.BigEndian.PutUint64(b[38:], uint64(day))
	h := sha256.Sum256(b[:])
	copy(id[:], h[:16])
	id.stamp((day+1)*DayMs, 8)
	return id
}

// Short is the part of an order's hash that recognises a repeated order.
type Short [8]byte

// Short shortens a hash.
func (h Hash) Short() Short { return Short(h[:8]) }

// State of a transaction number.
type State uint8

const (
	Done     State = 1
	Held     State = 2
	Released State = 3
	Expired  State = 4
)

func (s State) String() string {
	if s < 1 || s > 4 {
		return "unknown"
	}
	return [...]string{"", "completed", "held", "released", "expired"}[s]
}

// Ended is the record that closes a hold: completed, released or expired.
type Ended struct {
	Txn    ID
	UTCms  int64
	State  State
	Digest Short     // of the order that made the hold
	By     AccountNo // who ended it; nobody when it expired
}

// EndedSize is the stored size.
const EndedSize = 16 + 8 + 1 + 8 + 8

func (e *Ended) Encode() (b [EndedSize]byte) {
	copy(b[:], e.Txn[:])
	binary.BigEndian.PutUint64(b[16:], uint64(e.UTCms))
	b[24] = byte(e.State)
	copy(b[25:], e.Digest[:])
	binary.BigEndian.PutUint64(b[33:], uint64(e.By))
	return b
}

func DecodeEnded(b []byte) (e Ended, err error) {
	if len(b) != EndedSize || b[24] < byte(Done) || b[24] > byte(Expired) || State(b[24]) == Held {
		return e, errors.New("broken end of a hold")
	}
	e.Txn, e.UTCms = ID(b[:16]), int64(binary.BigEndian.Uint64(b[16:]))
	e.State, e.Digest = State(b[24]), Short(b[25:33])
	e.By = AccountNo(binary.BigEndian.Uint64(b[33:]))
	return e, nil
}

// ProofSize is the stored size of a payment order: everything else in the
// order is already in the debit entry that follows it.
const ProofSize = 1 + 8 + 64

// Proof keeps what the entries of a payment do not have.
func (s *SignedOrder) Proof() (b [ProofSize]byte) {
	b[0] = byte(s.Role)
	binary.BigEndian.PutUint64(b[1:], uint64(s.ValidUntil))
	copy(b[9:], s.Sigs[0][:])
	return b
}

// FromProof rebuilds the signed payment order from its proof and its debit
// entry. If any bit of the entry was changed, the signature no longer fits.
func FromProof(b []byte, instance ID, e *Entry) (s SignedOrder, err error) {
	if len(b) != ProofSize || e.Direction != Debit {
		return s, errors.New("broken proof")
	}
	s.Order = Order{Op: OpPay, Role: Role(b[0]), Safety: e.Safety, Instance: instance, Txn: e.Txn, Account: e.Account,
		Payee: e.Corresponding, Related: e.Related, Amount: e.Amount, Code: e.Code,
		ValidUntil: int64(binary.BigEndian.Uint64(b[1:])), Narration: e.Narration}
	s.Sigs[0] = Sig(b[9:])
	return s, nil
}
