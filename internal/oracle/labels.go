package oracle

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"fmt"
	"math/big"
	"slices"
	"strings"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
)

const labelPrefix = "sage-spec/vectors/"

// LabelKey derives the public signing key of a label of the vectors, whose
// seed is SHA-256(label).
func LabelKey(label string) (Key, error) {
	seed := sha256.Sum256([]byte(label))
	kind, _, _ := strings.Cut(strings.TrimPrefix(label, labelPrefix), "/")
	switch kind {
	case "ed25519":
		return ParseKey(AlgEd25519, ed25519.NewKeyFromSeed(seed[:])[32:])
	case "secp256k1":
		priv, err := ethcrypto.ToECDSA(seed[:])
		if err != nil {
			return Key{}, err
		}
		return ParseKey(AlgES256K, ethcrypto.FromECDSAPub(&priv.PublicKey))
	case "p256":
		priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), p256Scalar(seed[:]))
		if err != nil {
			return Key{}, err
		}
		pub, err := priv.PublicKey.Bytes()
		if err != nil {
			return Key{}, err
		}
		return ParseKey(AlgP256, pub)
	}
	return Key{}, fmt.Errorf("no kind of key for the label %q", label)
}

func p256Scalar(seed []byte) []byte {
	n := new(big.Int).SetBytes(seed)
	return n.Mod(n, elliptic.P256().Params().N).FillBytes(make([]byte, 32))
}

// signWithLabel makes the one signature that Ed25519 and RFC 6979 allow. digest
// is used by secp256k1 and message by Ed25519.
func signWithLabel(label string, message, digest []byte) ([]byte, error) {
	seed := sha256.Sum256([]byte(label))
	if strings.HasPrefix(label, labelPrefix+"ed25519/") {
		return ed25519.Sign(ed25519.NewKeyFromSeed(seed[:]), message), nil
	}
	priv, err := ethcrypto.ToECDSA(seed[:])
	if err != nil {
		return nil, err
	}
	return ethcrypto.Sign(digest, priv)
}

// kemPublic derives the X25519 public key of a label.
func kemPublic(label string) ([]byte, error) {
	seed := sha256.Sum256([]byte(label))
	priv, err := ecdh.X25519().NewPrivateKey(slices.Clone(seed[:]))
	if err != nil {
		return nil, err
	}
	return priv.PublicKey().Bytes(), nil
}
