package inspect

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/hex"
	"fmt"
	"strings"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	"github.com/sage-x-project/sage-inspector/internal/oracle"
)

// ParsePublicKey accepts a hex key: 32 bytes Ed25519, 33/65 bytes
// secp256k1, or 65 bytes P-256 when prefixed with "p256:".
func ParsePublicKey(spec string) (crypto.PublicKey, error) {
	text, isP256 := strings.CutPrefix(strings.TrimSpace(spec), "p256:")
	raw, err := hex.DecodeString(strings.TrimPrefix(text, "0x"))
	if err != nil {
		return nil, err
	}
	var key crypto.PublicKey
	switch {
	case isP256:
		key, err = ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
	case len(raw) == ed25519.PublicKeySize:
		key = ed25519.PublicKey(raw)
	case len(raw) == 33:
		key, err = ethcrypto.DecompressPubkey(raw)
	case len(raw) == 65:
		key, err = ethcrypto.UnmarshalPubkey(raw)
	default:
		return nil, fmt.Errorf("unsupported key length %d", len(raw))
	}
	if err != nil {
		return nil, err
	}
	_, err = signerKeyOf(key)
	return key, err
}

// signerKeyOf reads a key for both sides, which refuse the keys that 01 §2
// refuses.
func signerKeyOf(pub crypto.PublicKey) (*signerKey, error) {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		return newSignerKey(oracle.AlgEd25519, k)
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P256() {
			raw, err := k.Bytes()
			if err != nil {
				return nil, err
			}
			return newSignerKey(oracle.AlgP256, raw)
		}
		if k.Curve == ethcrypto.S256() {
			return newSignerKey(oracle.AlgES256K, ethcrypto.FromECDSAPub(k))
		}
	}
	return nil, fmt.Errorf("a %T is not a signing key of SAGE", pub)
}
