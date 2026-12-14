package conf

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
)

const (
	akpKty         = "AKP"
	akpAlgMLDSA65  = "ML-DSA-65"
	akpSeedSize    = 32
	akpKeyOpSign   = "sign"
	akpKeyOpVerify = "verify"
	akpUseSig      = "sig"
)

// AkpKey is an RFC 9964 ML-DSA key from GOTRUE_JWT_KEYS. Private is nil for a verify-only key.
// raw is the input JWK minus "priv", kept so PublicJWK can echo members GoTrue doesn't model.
type AkpKey struct {
	Kid     string
	Alg     string // always "ML-DSA-65" today; see ParseAkpKey
	KeyOps  []string
	Public  *mldsa.PublicKey
	Private *mldsa.PrivateKey
	raw     map[string]any
}

// IsAkp reports whether raw is a JSON object whose "kty" is "AKP". Malformed JSON is false.
func IsAkp(raw []byte) bool {
	var head struct {
		Kty string `json:"kty"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return false
	}
	return head.Kty == akpKty
}

// ParseAkpKey decodes one AKP JWK. Errors when: kty is not "AKP"; alg is missing or not "ML-DSA-65";
// kid is empty; pub is missing, not base64url (no padding), or not 1952 bytes; priv is present but not
// a 32-byte base64url seed; or priv's derived public key differs from pub. With priv, Private is
// mldsa.NewPrivateKey(mldsa.MLDSA65(), seed).
func ParseAkpKey(raw []byte) (*AkpKey, error) {
	var members map[string]any
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, fmt.Errorf("invalid AKP key: %w", err)
	}
	var jwk struct {
		Kty    string   `json:"kty"`
		Alg    string   `json:"alg"`
		Kid    string   `json:"kid"`
		Pub    string   `json:"pub"`
		Priv   *string  `json:"priv"`
		KeyOps []string `json:"key_ops"`
	}
	if err := json.Unmarshal(raw, &jwk); err != nil {
		return nil, fmt.Errorf("invalid AKP key: %w", err)
	}
	if jwk.Kty != akpKty {
		return nil, fmt.Errorf("invalid AKP key: kty must be %q", akpKty)
	}
	if jwk.Alg != akpAlgMLDSA65 {
		return nil, fmt.Errorf("invalid AKP key: alg must be %q", akpAlgMLDSA65)
	}
	if jwk.Kid == "" {
		return nil, fmt.Errorf("invalid AKP key: kid is required")
	}
	pubBytes, err := base64.RawURLEncoding.DecodeString(jwk.Pub)
	if err != nil {
		return nil, fmt.Errorf("invalid AKP key: pub is not base64url: %w", err)
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pubBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid AKP key: pub: %w", err)
	}

	key := &AkpKey{
		Kid:    jwk.Kid,
		Alg:    jwk.Alg,
		KeyOps: jwk.KeyOps,
		Public: pub,
	}
	if jwk.Priv != nil {
		seed, err := base64.RawURLEncoding.DecodeString(*jwk.Priv)
		if err != nil {
			return nil, fmt.Errorf("invalid AKP key: priv is not base64url: %w", err)
		}
		if len(seed) != akpSeedSize {
			return nil, fmt.Errorf("invalid AKP key: priv must be a %d-byte seed", akpSeedSize)
		}
		priv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
		if err != nil {
			return nil, fmt.Errorf("invalid AKP key: priv: %w", err)
		}
		if !bytes.Equal(priv.PublicKey().Bytes(), pub.Bytes()) {
			return nil, fmt.Errorf("invalid AKP key: priv does not match pub")
		}
		key.Private = priv
	}

	delete(members, "priv")
	key.raw = members
	return key, nil
}

// PublicJWK returns the key as served on /.well-known/jwks.json. Only the public members are copied,
// so nothing else an operator put in JWT_KEYS is published; "use":"sig" and "key_ops":["verify"] are
// forced, matching what decodePublicKey does for jwx keys.
func (k *AkpKey) PublicJWK() map[string]any {
	out := map[string]any{"use": akpUseSig, "key_ops": []string{akpKeyOpVerify}}
	for _, member := range []string{"kty", "kid", "alg", "pub"} {
		if value, ok := k.raw[member]; ok {
			out[member] = value
		}
	}
	return out
}

// CanSign reports whether the key has a private half and "sign" in KeyOps.
func (k *AkpKey) CanSign() bool {
	return k.Private != nil && slices.Contains(k.KeyOps, akpKeyOpSign)
}
