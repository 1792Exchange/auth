package api

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/conf"
)

func TestJwks(t *testing.T) {
	vectorBytes, err := os.ReadFile("../conf/testdata/mldsa-vectors.json")
	require.NoError(t, err)
	var vectors struct {
		JwkPrivate json.RawMessage `json:"jwk_private"`
	}
	require.NoError(t, json.Unmarshal(vectorBytes, &vectors))
	akpKey, err := conf.ParseAkpKey(vectors.JwkPrivate)
	require.NoError(t, err)

	// generate RSA key pair for testing
	rsaPrivateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaJwkPrivate, err := jwk.FromRaw(rsaPrivateKey)
	require.NoError(t, err)
	rsaJwkPublic, err := rsaJwkPrivate.PublicKey()
	require.NoError(t, err)
	kid := rsaJwkPublic.KeyID()

	cases := []struct {
		desc        string
		config      conf.JWTConfiguration
		expectedLen int
	}{
		{
			desc: "hmac key should not be returned",
			config: conf.JWTConfiguration{
				Aud:    "authenticated",
				Secret: "test-secret",
			},
			expectedLen: 0,
		},
		{
			desc: "rsa public key returned",
			config: conf.JWTConfiguration{
				Aud:    "authenticated",
				Secret: "test-secret",
				Keys: conf.JwtKeysDecoder{
					kid: conf.JwkInfo{
						PublicKey:  rsaJwkPublic,
						PrivateKey: rsaJwkPrivate,
					},
				},
			},
			expectedLen: 1,
		},
	}

	t.Run("ml-dsa public key returned", func(t *testing.T) {
		mockAPI, _, err := setupAPIForTest()
		require.NoError(t, err)
		mockAPI.config.JWT = conf.JWTConfiguration{
			Aud:    "authenticated",
			Secret: "test-secret",
			Keys:   conf.JwtKeysDecoder{akpKey.Kid: conf.JwkInfo{Akp: akpKey}},
		}

		req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
		w := httptest.NewRecorder()
		mockAPI.handler.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code)

		var data struct {
			Keys []map[string]any `json:"keys"`
		}
		require.NoError(t, json.NewDecoder(w.Body).Decode(&data))
		require.Len(t, data.Keys, 1)
		require.Equal(t, "AKP", data.Keys[0]["kty"])
		require.Equal(t, base64.RawURLEncoding.EncodeToString(akpKey.Public.Bytes()), data.Keys[0]["pub"])
		require.NotContains(t, data.Keys[0], "priv")
	})

	for _, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			mockAPI, _, err := setupAPIForTest()
			require.NoError(t, err)
			mockAPI.config.JWT = c.config

			req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
			w := httptest.NewRecorder()
			mockAPI.handler.ServeHTTP(w, req)
			require.Equal(t, http.StatusOK, w.Code)

			var data map[string]interface{}
			require.NoError(t, json.NewDecoder(w.Body).Decode(&data))
			require.Len(t, data["keys"], c.expectedLen)

			for _, key := range data["keys"].([]interface{}) {
				bytes, err := json.Marshal(key)
				require.NoError(t, err)
				actualKey, err := jwk.ParseKey(bytes)
				require.NoError(t, err)
				require.Equal(t, c.config.Keys[kid].PublicKey, actualKey)
			}
		})
	}
}
