package oracle

import (
	"math/big"
	"slices"
	"strings"
)

const base58Digits = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// decodeBase58 decodes the base58 text of at most 65 bytes, the longest value
// in a card. Every leading 1 is a zero byte.
func decodeBase58(s string) ([]byte, bool) {
	const longest = 90 // digits of 65 bytes
	if len(s) > longest {
		return nil, false
	}
	n := new(big.Int)
	for _, c := range []byte(s) {
		d := strings.IndexByte(base58Digits, c)
		if d < 0 {
			return nil, false
		}
		n.Add(n.Mul(n, big.NewInt(58)), big.NewInt(int64(d)))
	}
	zeros := len(s) - len(strings.TrimLeft(s, "1"))
	out := slices.Concat(make([]byte, zeros), n.Bytes())
	return out, len(out) <= 65
}
