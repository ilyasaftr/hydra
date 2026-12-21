// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package fosite

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/hydra/v2/fosite/token/jwt"
)

// A client JWKS holding both a classical RSA key and an AKP key must
// resolve either algorithm, and must not resolve an ML-DSA parameter
// set the key does not have.
func TestFindPublicKeyMixedJWKS(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	set := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &rsaKey.PublicKey, KeyID: "rsa-1", Algorithm: "RS256", Use: "sig"},
		{Key: mlKey.PublicKey(), KeyID: "ml-1", Algorithm: "ML-DSA-44", Use: "sig"},
	}}

	// The mixed set survives a JWKS JSON round trip (AKP included).
	raw, err := json.Marshal(set)
	require.NoError(t, err)
	var parsed jose.JSONWebKeySet
	require.NoError(t, json.Unmarshal(raw, &parsed))
	require.Len(t, parsed.Keys, 2)

	for _, tc := range []struct {
		alg  jose.SignatureAlgorithm
		kid  string
		want any
	}{
		{jose.RS256, "rsa-1", &rsaKey.PublicKey},
		{jose.MLDSA44, "", nil}, // resolved by family, checked below
	} {
		token := &jwt.Token{Method: tc.alg, Header: map[string]interface{}{}}
		if tc.kid != "" {
			token.Header["kid"] = tc.kid
		}
		key, err := findPublicKey(token, &parsed)
		require.NoError(t, err, tc.alg)
		if tc.want != nil {
			assert.Equal(t, tc.want, key)
		} else {
			_, ok := key.(*mldsa.PublicKey)
			assert.True(t, ok, "ML-DSA-44 must resolve the AKP key, got %T", key)
		}
	}

	// ML-DSA-65 against an ML-DSA-44 key does not resolve.
	token := &jwt.Token{Method: jose.MLDSA65, Header: map[string]interface{}{"kid": "ml-1"}}
	_, err = findPublicKey(token, &parsed)
	assert.Error(t, err)
}
