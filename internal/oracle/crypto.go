package oracle

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"slices"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
)

// Algorithm names of 01 §3.
const (
	AlgEd25519 = "ed25519"
	AlgES256K  = "es256k"
	AlgP256    = "ecdsa-p256-sha256"
)

// Key is a public signing key that passed the checks of 01 §1 and §2. Bytes is
// its canonical encoding: 32 bytes, or 65 bytes of uncompressed SEC1.
type Key struct {
	Alg   string
	Bytes []byte
}

// Equal reports whether both are the same key.
func (k Key) Equal(o Key) bool { return k.Alg == o.Alg && slices.Equal(k.Bytes, o.Bytes) }

// ID returns the key identifier of 01 §4.
func (k Key) ID() string { return KeyID(k.Bytes) }

// KeyID returns the key identifier of a canonical encoding.
func KeyID(canonical []byte) string {
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:8])
}

// EthereumAddress returns the address of an es256k key (01 §4).
func (k Key) EthereumAddress() string {
	return "0x" + hex.EncodeToString(ethcrypto.Keccak256(k.Bytes[1:])[12:])
}

// ParseKey reads a public key for one algorithm. A secp256k1 key has the three
// forms that a registry record can hold.
func ParseKey(alg string, raw []byte) (Key, error) {
	switch alg {
	case AlgEd25519:
		if err := checkEd25519(raw); err != nil {
			return Key{}, err
		}
		return Key{alg, slices.Clone(raw)}, nil
	case AlgES256K:
		pub, err := secp256k1Key(raw)
		if err != nil {
			return Key{}, refuse(KeyOnCurve, "not a secp256k1 key: %v", err)
		}
		return Key{alg, ethcrypto.FromECDSAPub(pub)}, nil
	case AlgP256:
		if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw); err != nil {
			return Key{}, refuse(KeyOnCurve, "not a P-256 key: %v", err)
		}
		return Key{alg, slices.Clone(raw)}, nil
	}
	return Key{}, refuse(AlgNamed, "the specification has no algorithm %q", alg)
}

func secp256k1Key(raw []byte) (*ecdsa.PublicKey, error) {
	switch len(raw) {
	case 33:
		return ethcrypto.DecompressPubkey(raw)
	case 64:
		raw = append([]byte{4}, raw...)
	}
	return ethcrypto.UnmarshalPubkey(raw)
}

// fieldPrime is 2^255 - 19 and groupOrder the order of the base point of
// edwards25519 (RFC 8032 §5.1).
func fieldPrime() *big.Int {
	p := new(big.Int).Lsh(big.NewInt(1), 255)
	return p.Sub(p, big.NewInt(19))
}

func groupOrder() *big.Int {
	c, _ := new(big.Int).SetString("27742317777372353535851937790883648493", 10)
	return c.Add(c, new(big.Int).Lsh(big.NewInt(1), 252))
}

// yCoordinate reads the 32 bytes of a point without the sign bit of x.
func yCoordinate(point []byte) *big.Int {
	b := slices.Clone(point)
	slices.Reverse(b)
	b[0] &= 0x7f
	return new(big.Int).SetBytes(b)
}

// checkEd25519 refuses an encoding with y >= p, a y that is not on the curve
// -x^2 + y^2 = 1 + d x^2 y^2, and the points of small order, which have one of
// five values of y: 0, 1, -1 and two of order 8.
func checkEd25519(raw []byte) error {
	if len(raw) != ed25519.PublicKeySize {
		return refuse(KeyEd25519, "an Ed25519 key has 32 bytes, not %d", len(raw))
	}
	y, p := yCoordinate(raw), fieldPrime()
	if y.Cmp(p) >= 0 {
		return refuse(KeyEd25519, "the key is not in its canonical encoding")
	}
	// x^2 = (y^2 - 1) / (d y^2 + 1) with d = -121665/121666. The quotient is a
	// square when the product of both parts is one.
	d := new(big.Int).ModInverse(big.NewInt(121666), p)
	d.Mod(d.Mul(d, big.NewInt(-121665)), p)
	square := new(big.Int).Mul(y, y)
	above := new(big.Int).Sub(square, big.NewInt(1))
	below := new(big.Int).Add(d.Mul(d, square), big.NewInt(1))
	if big.Jacobi(above.Mod(above.Mul(above, below), p), p) < 0 {
		return refuse(KeyEd25519, "the key is not a point of the curve")
	}
	eighth, _ := new(big.Int).SetString("2707385501144840649318225287225658788936804267575313519463743609750303402022", 10)
	for _, small := range []*big.Int{big.NewInt(0), big.NewInt(1), new(big.Int).Sub(p, big.NewInt(1)), eighth, new(big.Int).Sub(p, eighth)} {
		if y.Cmp(small) == 0 {
			return refuse(KeyEd25519, "the key is a point of small order")
		}
	}
	return nil
}

// checkSignature refuses every encoding but the one of 01 §2.
func checkSignature(alg string, sig []byte) error {
	if alg == AlgEd25519 {
		if len(sig) != ed25519.SignatureSize {
			return refuse(SignatureForm, "an Ed25519 signature has 64 bytes, not %d", len(sig))
		}
		s := slices.Clone(sig[32:])
		slices.Reverse(s)
		if yCoordinate(sig[:32]).Cmp(fieldPrime()) >= 0 || new(big.Int).SetBytes(s).Cmp(groupOrder()) >= 0 {
			return refuse(SignatureForm, "R or S is not in its canonical encoding")
		}
		return nil
	}
	n, size := elliptic.P256().Params().N, 64
	if alg == AlgES256K {
		n, size = ethcrypto.S256().Params().N, 65
	}
	if len(sig) != size {
		return refuse(SignatureForm, "a signature of %s has %d bytes, not %d", alg, size, len(sig))
	}
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:64])
	if r.Sign() == 0 || s.Sign() == 0 || r.Cmp(n) >= 0 || s.Cmp(new(big.Int).Rsh(n, 1)) > 0 {
		return refuse(SignatureForm, "r or s is out of range, or s is in the upper half")
	}
	if size == 65 && sig[64] > 1 {
		return refuse(SignatureForm, "v is %d, not 0 or 1", sig[64])
	}
	return nil
}

// Verify checks a signature over message with the rules of 01 §2.
func (k Key) Verify(message, sig []byte) error {
	digest := ethcrypto.Keccak256(message)
	if k.Alg == AlgP256 {
		sum := sha256.Sum256(message)
		digest = sum[:]
	}
	return k.verify(message, digest, sig)
}

// verify checks sig over message for Ed25519, and over digest for the others.
func (k Key) verify(message, digest, sig []byte) error {
	if err := checkSignature(k.Alg, sig); err != nil {
		return err
	}
	switch k.Alg {
	case AlgEd25519:
		if !ed25519.Verify(k.Bytes, message, sig) {
			return refuse(SignatureValid, "the signature is not one of this key over these bytes")
		}
	case AlgES256K:
		got, err := ethcrypto.Ecrecover(digest, sig)
		if err != nil || !slices.Equal(got, k.Bytes) {
			return refuse(KeyRecovered, "the signature recovers to another key")
		}
	case AlgP256:
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), k.Bytes)
		if err != nil {
			return err
		}
		if !ecdsa.Verify(pub, digest, new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return refuse(SignatureValid, "the signature is not one of this key over these bytes")
		}
	default:
		return refuse(AlgNamed, "the specification has no algorithm %q", k.Alg)
	}
	return nil
}
