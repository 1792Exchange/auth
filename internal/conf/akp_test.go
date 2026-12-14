package conf

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

const akpVectorsPath = "testdata/mldsa-vectors.json"

func loadAkpVectorJWKs(t *testing.T) (private, public map[string]any) {
	t.Helper()
	data, err := os.ReadFile(akpVectorsPath)
	require.NoError(t, err)
	var vectors struct {
		JwkPrivate map[string]any `json:"jwk_private"`
		JwkPublic  map[string]any `json:"jwk_public"`
	}
	require.NoError(t, json.Unmarshal(data, &vectors))
	return vectors.JwkPrivate, vectors.JwkPublic
}

func marshalAkpJWK(t *testing.T, jwk map[string]any) []byte {
	t.Helper()
	out, err := json.Marshal(jwk)
	require.NoError(t, err)
	return out
}

func TestParseAkpKey_Private(t *testing.T) {
	private, _ := loadAkpVectorJWKs(t)
	key, err := ParseAkpKey(marshalAkpJWK(t, private))
	require.NoError(t, err)

	pub, err := base64.RawURLEncoding.DecodeString(private["pub"].(string))
	require.NoError(t, err)
	require.True(t, key.CanSign())
	require.Equal(t, pub, key.Public.Bytes())
}

func TestParseAkpKey_Public(t *testing.T) {
	_, public := loadAkpVectorJWKs(t)
	key, err := ParseAkpKey(marshalAkpJWK(t, public))
	require.NoError(t, err)

	require.Nil(t, key.Private)
	require.False(t, key.CanSign())
}

func TestParseAkpKey_Rejects(t *testing.T) {
	private, _ := loadAkpVectorJWKs(t)
	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	cases := []struct {
		name   string
		modify func(jwk map[string]any)
	}{
		{"no alg", func(jwk map[string]any) { delete(jwk, "alg") }},
		{"alg ML-DSA-44", func(jwk map[string]any) { jwk["alg"] = "ML-DSA-44" }},
		{"empty kid", func(jwk map[string]any) { jwk["kid"] = "" }},
		{"short pub", func(jwk map[string]any) {
			jwk["pub"] = base64.RawURLEncoding.EncodeToString(make([]byte, 100))
		}},
		{"short priv", func(jwk map[string]any) {
			jwk["priv"] = base64.RawURLEncoding.EncodeToString(make([]byte, 31))
		}},
		{"priv from another key", func(jwk map[string]any) {
			jwk["priv"] = base64.RawURLEncoding.EncodeToString(other.Bytes())
		}},
		{"kty EC", func(jwk map[string]any) { jwk["kty"] = "EC" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			jwk := make(map[string]any, len(private))
			for k, v := range private {
				jwk[k] = v
			}
			tc.modify(jwk)
			_, err := ParseAkpKey(marshalAkpJWK(t, jwk))
			require.Error(t, err)
		})
	}
}

func TestPublicJWK_DropsPriv(t *testing.T) {
	private, _ := loadAkpVectorJWKs(t)
	private["x_operator_note"] = "not for publication"
	key, err := ParseAkpKey(marshalAkpJWK(t, private))
	require.NoError(t, err)

	jwk := key.PublicJWK()
	require.NotContains(t, jwk, "priv")
	require.NotContains(t, jwk, "x_operator_note")
	require.Equal(t, private["pub"], jwk["pub"])
	require.Equal(t, []string{"verify"}, jwk["key_ops"])
}

func TestIsAkp(t *testing.T) {
	_, public := loadAkpVectorJWKs(t)
	require.True(t, IsAkp(marshalAkpJWK(t, public)))
	require.False(t, IsAkp([]byte(`{"kty":"EC"}`)))
	require.False(t, IsAkp([]byte(`not json`)))
}
