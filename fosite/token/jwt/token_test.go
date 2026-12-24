// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
)

func mustMLDSA87(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	return key
}

func TestMLDSA87TokenRoundTrip(t *testing.T) {
	key := mustMLDSA87(t)
	token := NewWithClaims(jose.MLDSA87, MapClaims{
		"aud": "foo",
		"exp": time.Now().UTC().Add(time.Hour).Unix(),
		"iat": time.Now().UTC().Unix(),
		"sub": "nestor",
	})
	raw, err := token.SignedString(key)
	require.NoError(t, err)
	parsed, err := ParseWithClaims(raw, MapClaims{}, func(*Token) (interface{}, error) {
		return key.PublicKey(), nil
	})
	require.NoError(t, err)
	require.True(t, parsed.Valid())
	require.Equal(t, jose.MLDSA87, parsed.Method)
	require.Equal(t, "JWT", parsed.Header["typ"])
}

func TestClassicalAndNoneTokensRejected(t *testing.T) {
	key := mustMLDSA87(t)
	claims := MapClaims{"sub": "nestor", "exp": time.Now().UTC().Add(time.Hour).Unix()}

	// alg=none cannot be produced and is not parsed.
	_, err := NewWithClaims(jose.SignatureAlgorithm("none"), claims).SignedString(key)
	require.Error(t, err)
	unsigned := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"nestor"}`)) + "."
	_, err = ParseWithClaims(unsigned, MapClaims{}, func(*Token) (interface{}, error) { return key.PublicKey(), nil })
	require.Error(t, err)

	// ML-DSA-44 (middle tier) and RS256 tokens are rejected at parse.
	mldsa44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	for _, tc := range []struct {
		alg jose.SignatureAlgorithm
		key interface{}
	}{
		{jose.MLDSA44, mldsa44},
		{jose.MLDSA65, mustMLDSA65(t)},
	} {
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: tc.alg, Key: tc.key}, nil)
		require.NoError(t, err)
		raw, err := jwt.Signed(signer).Claims(map[string]interface{}(claims)).Serialize()
		require.NoError(t, err)
		_, err = ParseWithClaims(raw, MapClaims{}, func(*Token) (interface{}, error) { return key.PublicKey(), nil })
		require.Error(t, err, "alg %s must be rejected", tc.alg)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: rsaKey}, nil)
	require.NoError(t, err)
	raw, err := jwt.Signed(signer).Claims(map[string]interface{}(claims)).Serialize()
	require.NoError(t, err)
	_, err = ParseWithClaims(raw, MapClaims{}, func(*Token) (interface{}, error) { return &rsaKey.PublicKey, nil })
	require.Error(t, err)
}

func mustMLDSA65(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	return key
}
