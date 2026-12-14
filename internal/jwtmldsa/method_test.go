package jwtmldsa

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

type vectors struct {
	JwkPublic  struct{ Pub string }  `json:"jwk_public"`
	JwkPrivate struct{ Priv string } `json:"jwk_private"`
	Tokens     map[string]string     `json:"tokens"`
}

func loadVectors(t *testing.T) vectors {
	raw, err := os.ReadFile("../conf/testdata/mldsa-vectors.json")
	require.NoError(t, err)
	var v vectors
	require.NoError(t, json.Unmarshal(raw, &v))
	return v
}

func decode(t *testing.T, s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(s)
	require.NoError(t, err)
	return b
}

func TestVerify_Vectors(t *testing.T) {
	v := loadVectors(t)
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), decode(t, v.JwkPublic.Pub))
	require.NoError(t, err)

	parser := jwt.NewParser(jwt.WithValidMethods([]string{Alg}), jwt.WithoutClaimsValidation())
	keyfunc := func(*jwt.Token) (any, error) { return pub, nil }

	for _, name := range []string{"valid", "expired", "unknown_kid"} {
		t.Run(name, func(t *testing.T) {
			tok, err := parser.Parse(v.Tokens[name], keyfunc)
			require.NoError(t, err)
			require.True(t, tok.Valid)
		})
	}
	for _, name := range []string{"tampered", "foreign_key"} {
		t.Run(name, func(t *testing.T) {
			_, err := parser.Parse(v.Tokens[name], keyfunc)
			require.ErrorIs(t, err, jwt.ErrSignatureInvalid)
		})
	}
}

func TestSignRoundTrip(t *testing.T) {
	v := loadVectors(t)
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), decode(t, v.JwkPrivate.Priv))
	require.NoError(t, err)

	signed, err := jwt.NewWithClaims(SigningMethodMLDSA65, jwt.MapClaims{"sub": "abc"}).SignedString(priv)
	require.NoError(t, err)

	parser := jwt.NewParser(jwt.WithValidMethods([]string{Alg}))
	tok, err := parser.Parse(signed, func(*jwt.Token) (any, error) { return priv.PublicKey(), nil })
	require.NoError(t, err)
	require.True(t, tok.Valid)
	require.Equal(t, Alg, tok.Header["alg"])
}

func TestWrongKeyType(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	_, err = SigningMethodMLDSA65.Sign("a.b", ec)
	require.ErrorIs(t, err, jwt.ErrInvalidKeyType)

	err = SigningMethodMLDSA65.Verify("a.b", []byte("sig"), []byte("key"))
	require.ErrorIs(t, err, jwt.ErrInvalidKeyType)
}
