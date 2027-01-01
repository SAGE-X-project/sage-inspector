package inspect

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/sage-x-project/sage/core/crypto"

	"github.com/sage-x-project/sage-inspector/internal/oracle"
)

// observePlace calls the steps of the library one by one, where its API has
// them, and checks that the step named by v is the one that refuses the input.
// seen is false when the API shows only the code.
func observePlace(suite string, v vector) (seen bool, err error) {
	want := oracle.Place(v.place())
	var got oracle.Place
	switch {
	case suite == "crypto":
		got, err = signaturePlace(v.Input)
	case suite == "rfc9421" && want != oracle.MessageReplay:
		got, err = messagePlace(v.Input)
	default:
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if got != want {
		return false, fmt.Errorf("the library refuses the input when %q", got)
	}
	return true, nil
}

func signaturePlace(in map[string]any) (oracle.Place, error) {
	var raw [3][]byte
	for i, name := range []string{"public_key", "message", "signature"} {
		text, _ := in[name].(string)
		var err error
		if raw[i], err = hex.DecodeString(text); err != nil {
			return "", err
		}
	}
	alg, _ := in["alg"].(string)
	key, place, err := libraryKey(alg, raw[0])
	if err != nil {
		return place, nil
	}
	sig, err := crypto.ParseSignature(key.Alg(), raw[2])
	if err != nil {
		return oracle.SignatureForm, nil
	}
	if crypto.Verify(key, sig, raw[1]) == nil {
		return "", errors.New("no step of the library refuses the signature")
	}
	if alg == oracle.AlgES256K {
		return oracle.KeyRecovered, nil
	}
	return oracle.SignatureValid, nil
}

func messagePlace(in map[string]any) (oracle.Place, error) {
	r, err := oracle.ReadReceived(in)
	if err != nil {
		return "", err
	}
	key, err := newSignerKey(r.Key.Alg, r.Key.Bytes)
	if err != nil {
		return "", err
	}
	out := libraryMessage(r.Message, "", key, r.Now)
	if out.Err == nil {
		return "", errors.New("no step of the library refuses the message")
	}
	return out.Place, nil
}
