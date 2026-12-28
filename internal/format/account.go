package format

import (
	"errors"
	"fmt"
)

// AccountNo is a 16-digit number: 14 digits plus 2 check digits (ISO 7064 MOD 97-10).
type AccountNo uint64

const maxAccount = 10_000_000_000_000_000

// MakeAccountNo adds the two check digits to a 14-digit number.
func MakeAccountNo(body uint64) AccountNo {
	body %= maxAccount / 100
	return AccountNo(body*100 + 98 - (body*100)%97)
}

// Valid reports whether the check digits are right.
func (a AccountNo) Valid() bool { return a > 0 && a < maxAccount && a%97 == 1 }

// String gives the 16 digits, or "" for "no account".
func (a AccountNo) String() string {
	if a == 0 {
		return ""
	}
	return fmt.Sprintf("%016d", uint64(a))
}

// ParseAccountNo reads 16 digits; spaces between them are allowed.
func ParseAccountNo(s string) (AccountNo, error) {
	var v uint64
	n := 0
	for _, c := range s {
		if c == ' ' {
			continue
		}
		if c < '0' || c > '9' {
			return 0, errors.New("an account number has only digits")
		}
		if n++; n > 16 {
			break
		}
		v = v*10 + uint64(c-'0')
	}
	if n != 16 {
		return 0, errors.New("an account number has 16 digits")
	}
	if !AccountNo(v).Valid() {
		return 0, errors.New("the check digits are wrong")
	}
	return AccountNo(v), nil
}

func putAccount(b []byte, a AccountNo) {
	if a == 0 {
		clear(b[:16])
		return
	}
	v := uint64(a)
	for i := 15; i >= 0; i-- {
		b[i] = byte('0' + v%10)
		v /= 10
	}
}

func getAccount(b []byte) (AccountNo, error) {
	if b[0] == 0 {
		for _, c := range b[:16] {
			if c != 0 {
				return 0, errors.New("bad account field")
			}
		}
		return 0, nil
	}
	return ParseAccountNo(string(b[:16]))
}
