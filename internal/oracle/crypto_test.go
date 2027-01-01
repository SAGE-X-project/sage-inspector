package oracle

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
)

const (
	edLabel = labelPrefix + "ed25519/test"
	k1Label = labelPrefix + "secp256k1/test"
)

func testKey(t *testing.T, label string) Key {
	t.Helper()
	k, err := LabelKey(label)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestEd25519Keys: every encoding of a point of small order is refused, and
// every y from p on (01 §2).
func TestEd25519Keys(t *testing.T) {
	f := strings.Repeat("f", 60)
	zero := strings.Repeat("0", 60)
	for _, h := range []string{
		"00" + zero + "00", "00" + zero + "80", "01" + zero + "00", "01" + zero + "80", "ec" + f + "7f", "ec" + f + "ff",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
		"ed" + f + "7f", "ee" + f + "7f", "ed" + f + "ff", "ff" + f + "7f", "00",
		"02" + zero + "00", // not on the curve
	} {
		raw, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseKey(AlgEd25519, raw); PlaceOf(err) != KeyEd25519 {
			t.Errorf("%s: %v", h, err)
		}
	}
}

// TestEd25519Curve: every key of a seed is a point of the curve.
func TestEd25519Curve(t *testing.T) {
	for i := range 64 {
		testKey(t, fmt.Sprintf("%sed25519/%d", labelPrefix, i))
	}
}

func TestKeyForms(t *testing.T) {
	k := testKey(t, k1Label)
	compressed := append([]byte{2 + k.Bytes[64]&1}, k.Bytes[1:33]...)
	for _, raw := range [][]byte{k.Bytes, k.Bytes[1:], compressed} {
		if got, err := ParseKey(AlgES256K, raw); err != nil || !got.Equal(k) {
			t.Errorf("%d bytes: %v", len(raw), err)
		}
	}
	wrong := slices.Clone(k.Bytes)
	wrong[64] ^= 1
	for _, tc := range []struct {
		alg   string
		raw   []byte
		place Place
	}{
		{AlgES256K, wrong, KeyOnCurve}, {AlgES256K, k.Bytes[:64], KeyOnCurve}, {AlgES256K, nil, KeyOnCurve},
		{AlgP256, k.Bytes, KeyOnCurve}, {AlgP256, compressed, KeyOnCurve}, {"rsa", k.Bytes, AlgNamed}, {"", nil, AlgNamed}, {"ED25519", nil, AlgNamed},
	} {
		if _, err := ParseKey(tc.alg, tc.raw); PlaceOf(err) != tc.place {
			t.Errorf("%s, %d bytes: %v", tc.alg, len(tc.raw), err)
		}
	}
}

// TestSignatureForms: only the one encoding of 01 §2 is taken.
func TestSignatureForms(t *testing.T) {
	message := []byte("message")
	sign := func(label string) []byte {
		sig, err := signWithLabel(label, message, ethcrypto.Keccak256(message))
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	change := func(sig []byte, f func([]byte)) []byte {
		out := slices.Clone(sig)
		f(out)
		return out
	}
	set := func(from int, n *big.Int) func([]byte) { return func(b []byte) { n.FillBytes(b[from : from+32]) } }
	ed, k1 := sign(edLabel), sign(k1Label)
	order := ethcrypto.S256().Params().N
	upper := new(big.Int).Sub(order, new(big.Int).SetBytes(k1[32:64]))
	for _, tc := range []struct {
		name, label string
		sig         []byte
		place       Place
	}{
		{"good", edLabel, ed, ""},
		{"63 bytes", edLabel, ed[:63], SignatureForm},
		{"S + 8L", edLabel, change(ed, func(b []byte) { b[63] |= 0x80 }), SignatureForm},
		{"R = p", edLabel, change(ed, func(b []byte) { copy(b, bytes.Repeat([]byte{0xff}, 32)); b[0], b[31] = 0xed, 0x7f }), SignatureForm},
		{"another message", edLabel, change(ed, func(b []byte) { b[40] ^= 1 }), SignatureValid},
		{"good", k1Label, k1, ""},
		{"v 27", k1Label, change(k1, func(b []byte) { b[64] += 27 }), SignatureForm},
		{"v 2", k1Label, change(k1, func(b []byte) { b[64] = 2 }), SignatureForm},
		{"other v", k1Label, change(k1, func(b []byte) { b[64] ^= 1 }), KeyRecovered},
		{"upper s", k1Label, change(k1, set(32, upper)), SignatureForm},
		{"r 0", k1Label, change(k1, set(0, new(big.Int))), SignatureForm},
		{"s 0", k1Label, change(k1, set(32, new(big.Int))), SignatureForm},
		{"r n", k1Label, change(k1, set(0, order)), SignatureForm},
		{"64 bytes", k1Label, k1[:64], SignatureForm},
	} {
		if err := testKey(t, tc.label).Verify(message, tc.sig); PlaceOf(err) != tc.place || (err == nil) != (tc.place == "") {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func TestP256(t *testing.T) {
	label := labelPrefix + "p256/test"
	seed := sha256.Sum256([]byte(label))
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), p256Scalar(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("message"))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	n := elliptic.P256().Params().N
	low, high := s, new(big.Int).Sub(n, s)
	if low.Cmp(high) > 0 {
		low, high = high, low
	}
	key := testKey(t, label)
	encode := func(s *big.Int) []byte {
		return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	}
	if err := key.Verify([]byte("message"), encode(low)); err != nil {
		t.Error(err)
	}
	if err := key.Verify([]byte("message"), encode(high)); PlaceOf(err) != SignatureForm {
		t.Errorf("s in the upper half: %v", err)
	}
	if err := key.Verify([]byte("massage"), encode(low)); PlaceOf(err) != SignatureValid {
		t.Errorf("another message: %v", err)
	}
}

func TestLabels(t *testing.T) {
	if _, err := LabelKey(labelPrefix + "rsa/a"); err == nil {
		t.Error("a label of an unknown kind has a key")
	}
	if len(testKey(t, edLabel).ID()) != 16 {
		t.Error("a key identifier has 16 digits")
	}
}
