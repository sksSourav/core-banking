package format

import (
	"errors"
	"fmt"
	"math"
	"strings"
)

// ParseMoney reads "12.5" as 12500000 millionths. It never rounds.
func ParseMoney(s string) (int64, error) {
	whole, part, _ := strings.Cut(strings.TrimSpace(s), ".")
	if whole == "" && part == "" || len(part) > 6 {
		return 0, errors.New("an amount looks like 12.5, with at most 6 digits after the point")
	}
	var v int64
	for _, c := range whole + part + strings.Repeat("0", 6-len(part)) {
		if c < '0' || c > '9' {
			return 0, errors.New("an amount has only digits and one point")
		}
		if v > (math.MaxInt64-9)/10 {
			return 0, errors.New("the amount is too large")
		}
		v = v*10 + int64(c-'0')
	}
	return v, nil
}

// Money writes millionths as units, without needless zeros.
func Money(v int64) string {
	sign := ""
	u := uint64(v)
	if v < 0 {
		sign, u = "-", -u
	}
	s := fmt.Sprintf("%s%d.%06d", sign, u/Micros, u%Micros)
	s = strings.TrimRight(s, "0")
	if i := strings.IndexByte(s, '.'); len(s)-i < 3 {
		s += strings.Repeat("0", 3-(len(s)-i))
	}
	return s
}
