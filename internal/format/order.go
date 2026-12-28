package format

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// Op says what an order asks the core to do.
type Op uint8

const (
	OpOpen    Op = 1 // open an account
	OpPay     Op = 2 // hold, confirm, commit and complete in one step
	OpHold    Op = 3 // only reserve the money
	OpCommit  Op = 4 // the payer completes a hold
	OpRelease Op = 5 // the payee declines a hold
	OpIssue   Op = 6 // new money from the issuance account
	OpFee     Op = 7 // one account's fee for one past day
)

// Role says who signed an order.
type Role uint8

const (
	RoleHolder     Role = 0
	RoleCourt      Role = 1 // only for corrections
	RoleIssuers    Role = 2 // two keys
	RoleFeeServers Role = 3 // two keys
)

const (
	OrderSize       = 224
	SignedOrderSize = OrderSize + 128
)

var orderMagic = [4]byte{'C', 'B', 'O', '1'}

// Order is a signed request to the core. It is kept in the log next to the
// entries it caused, so an auditor can prove that every debit was authorised.
type Order struct {
	Op         Op        `json:"op"`
	Role       Role      `json:"role"`
	Safety     uint8     `json:"safety"`
	Instance   ID        `json:"instance"`
	Txn        ID        `json:"txn"`
	Account    AccountNo `json:"account"`
	Payee      AccountNo `json:"payee"`
	Related    ID        `json:"related"`
	Amount     int64     `json:"amount"`
	Code       uint32    `json:"code"`
	Zone       uint32    `json:"zone"`
	ValidUntil int64     `json:"valid_until"`
	HoldUntil  int64     `json:"hold_until"`
	Day        int64     `json:"day"`   // fee orders: days since 1970-01-01
	First      uint64    `json:"first"` // fee orders: first and last position covered
	Last       uint64    `json:"last"`
	Count      uint64    `json:"count"`
	Narration  Hash      `json:"narration"`
	PublicKey  Hash      `json:"public_key"`
}

// Encode gives the 224 bytes that are signed.
func (o *Order) Encode() (b [OrderSize]byte) {
	be := binary.BigEndian
	copy(b[0:], orderMagic[:])
	b[4], b[5], b[6] = byte(o.Op), byte(o.Role), o.Safety
	copy(b[8:], o.Instance[:])
	copy(b[24:], o.Txn[:])
	putAccount(b[40:], o.Account)
	putAccount(b[56:], o.Payee)
	copy(b[72:], o.Related[:])
	be.PutUint64(b[88:], uint64(o.Amount))
	be.PutUint32(b[96:], o.Code)
	be.PutUint32(b[100:], o.Zone)
	be.PutUint64(b[104:], uint64(o.ValidUntil))
	be.PutUint64(b[112:], uint64(o.HoldUntil))
	be.PutUint64(b[120:], uint64(o.Day))
	be.PutUint64(b[128:], o.First)
	be.PutUint64(b[136:], o.Last)
	be.PutUint64(b[144:], o.Count)
	copy(b[152:], o.Narration[:])
	copy(b[184:], o.PublicKey[:])
	return b
}

// DecodeOrder is the exact inverse of Encode.
func DecodeOrder(b []byte) (o Order, err error) {
	if len(b) != OrderSize || [4]byte(b[:4]) != orderMagic {
		return o, errors.New("not an order")
	}
	be := binary.BigEndian
	o.Op, o.Role, o.Safety = Op(b[4]), Role(b[5]), b[6]
	o.Instance, o.Txn = ID(b[8:24]), ID(b[24:40])
	if o.Account, err = getAccount(b[40:56]); err != nil {
		return o, err
	}
	if o.Payee, err = getAccount(b[56:72]); err != nil {
		return o, err
	}
	o.Related = ID(b[72:88])
	o.Amount = int64(be.Uint64(b[88:]))
	o.Code, o.Zone = be.Uint32(b[96:]), be.Uint32(b[100:])
	o.ValidUntil, o.HoldUntil = int64(be.Uint64(b[104:])), int64(be.Uint64(b[112:]))
	o.Day = int64(be.Uint64(b[120:]))
	o.First, o.Last, o.Count = be.Uint64(b[128:]), be.Uint64(b[136:]), be.Uint64(b[144:])
	o.Narration, o.PublicKey = Hash(b[152:184]), Hash(b[184:216])
	if o.Encode() != [OrderSize]byte(b) {
		return o, errors.New("order has bytes that mean nothing")
	}
	return o, nil
}

// SignedOrder is an order with one or two signatures.
type SignedOrder struct {
	Order
	Sigs [2]Sig `json:"signatures"`
}

// Sign fills signature slot i.
func (s *SignedOrder) Sign(i int, k ed25519.PrivateKey) {
	b := s.Encode()
	s.Sigs[i] = Sig(ed25519.Sign(k, b[:]))
}

// Digest identifies the order's content.
func (o *Order) Digest() Hash {
	b := o.Encode()
	return sha256.Sum256(b[:])
}

// AppendTo adds the 352 stored bytes to b.
func (s *SignedOrder) AppendTo(b []byte) []byte {
	e := s.Encode()
	b = append(b, e[:]...)
	b = append(b, s.Sigs[0][:]...)
	return append(b, s.Sigs[1][:]...)
}

// DecodeSignedOrder reads the 352 stored bytes.
func DecodeSignedOrder(b []byte) (s SignedOrder, err error) {
	if len(b) != SignedOrderSize {
		return s, errors.New("wrong order size")
	}
	s.Order, err = DecodeOrder(b[:OrderSize])
	s.Sigs[0], s.Sigs[1] = Sig(b[OrderSize:OrderSize+64]), Sig(b[OrderSize+64:])
	return s, err
}

func (a AccountNo) MarshalText() ([]byte, error) { return []byte(a.String()), nil }
func (a *AccountNo) UnmarshalText(b []byte) (err error) {
	if len(b) == 0 {
		*a = 0
		return nil
	}
	*a, err = ParseAccountNo(string(b))
	return err
}

// FeeTxn gives the only transaction number a fee for this account and day can
// have, so charging one day twice is impossible.
func FeeTxn(instance ID, a AccountNo, day int64) ID {
	var b [6 + 16 + 16 + 8]byte
	copy(b[:], "CBFEE1")
	copy(b[6:], instance[:])
	putAccount(b[22:], a)
	binary.BigEndian.PutUint64(b[38:], uint64(day))
	h := sha256.Sum256(b[:])
	return ID(h[:16])
}

// AccountCandidate gives the n-th number to try for a new account. The number
// depends only on the opening order, so replaying the log gives the same one.
func AccountCandidate(instance, txn ID, key Hash, n uint32) AccountNo {
	var b [6 + 16 + 16 + 32 + 4]byte
	copy(b[:], "CBACC1")
	copy(b[6:], instance[:])
	copy(b[22:], txn[:])
	copy(b[38:], key[:])
	binary.BigEndian.PutUint32(b[70:], n)
	h := sha256.Sum256(b[:])
	return MakeAccountNo(binary.BigEndian.Uint64(h[:8]))
}

const DayMs = 86_400_000

// DayOf gives the UTC day number of a time.
func DayOf(ms int64) int64 { return ms / DayMs }
