// Package jwtmldsa plugs RFC 9964 ML-DSA-65 into golang-jwt as a SigningMethod.
package jwtmldsa

import (
	"crypto/mldsa"
	"crypto/rand"

	"github.com/golang-jwt/jwt/v5"
)

const Alg = "ML-DSA-65"

type signingMethod struct{}

// SigningMethodMLDSA65 signs and verifies pure ML-DSA-65 with an empty context over the JWS signing
// input. Registered with jwt.RegisterSigningMethod in init, so a jwt.Parser with "ML-DSA-65" in
// WithValidMethods resolves it from the header.
var SigningMethodMLDSA65 jwt.SigningMethod = signingMethod{}

func init() {
	jwt.RegisterSigningMethod(Alg, func() jwt.SigningMethod { return SigningMethodMLDSA65 })
}

func (signingMethod) Alg() string { return Alg }

// Sign: key must be *mldsa.PrivateKey, else jwt.ErrInvalidKeyType. Uses key.Sign(rand.Reader,
// []byte(signingString), &mldsa.Options{}) — hedged signing, empty context.
func (signingMethod) Sign(signingString string, key any) ([]byte, error) {
	priv, ok := key.(*mldsa.PrivateKey)
	if !ok {
		return nil, jwt.ErrInvalidKeyType
	}
	return priv.Sign(rand.Reader, []byte(signingString), &mldsa.Options{})
}

// Verify: key must be *mldsa.PublicKey, else jwt.ErrInvalidKeyType. Returns jwt.ErrSignatureInvalid
// when mldsa.Verify fails.
func (signingMethod) Verify(signingString string, sig []byte, key any) error {
	pub, ok := key.(*mldsa.PublicKey)
	if !ok {
		return jwt.ErrInvalidKeyType
	}
	if err := mldsa.Verify(pub, []byte(signingString), sig, &mldsa.Options{}); err != nil {
		return jwt.ErrSignatureInvalid
	}
	return nil
}
