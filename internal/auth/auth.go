// Package auth decides which keys must have signed an order.
package auth

import (
	"crypto/ed25519"

	. "corebank/internal/format"
)

// Verify checks an order's signatures. holder is the public key of the account
// that acts, or zero if that account does not exist.
func Verify(g *Genesis, s *SignedOrder, holder Hash) bool {
	b := s.Encode()
	ok := func(k Hash, sig Sig) bool {
		return k != (Hash{}) && ed25519.Verify(k[:], b[:], sig[:])
	}
	one := s.Sigs[1] == (Sig{})
	switch s.Role {
	case RoleHolder:
		switch s.Op {
		case OpOpen:
			return one && ok(s.PublicKey, s.Sigs[0])
		case OpPay, OpHold, OpCommit, OpRelease:
			return one && ok(holder, s.Sigs[0])
		}
	case RoleCourt:
		return one && s.Op == OpPay && s.Code == CodeCorrection && ok(g.CourtKey, s.Sigs[0])
	case RoleIssuers:
		return s.Op == OpIssue && ok(g.IssuerKeys[0], s.Sigs[0]) && ok(g.IssuerKeys[1], s.Sigs[1])
	case RoleCustomers:
		return one && s.Op == OpMark && ok(g.CustomerKey, s.Sigs[0])
	case RoleFeeServers:
		return s.Op == OpFee && ok(g.FeeServerKeys[0], s.Sigs[0]) && ok(g.FeeServerKeys[1], s.Sigs[1])
	}
	return false
}
