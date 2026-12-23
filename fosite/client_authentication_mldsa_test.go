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
// resolve only the ML-DSA-87 key: classical and middle-tier ML-DSA
// parameter sets are rejected.
func TestFindPublicKeyMixedJWKS(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	set := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &rsaKey.PublicKey, KeyID: "rsa-1", Algorithm: "RS256", Use: "sig"},
		{Key: mlKey.PublicKey(), KeyID: "ml-1", Algorithm: "ML-DSA-87", Use: "sig"},
	}}

	// The mixed set survives a JWKS JSON round trip (AKP included).
	raw, err := json.Marshal(set)
	require.NoError(t, err)
	var parsed jose.JSONWebKeySet
	require.NoError(t, json.Unmarshal(raw, &parsed))
	require.Len(t, parsed.Keys, 2)

	for _, tc := range []struct {
		alg     jose.SignatureAlgorithm
		kid     string
		wantErr bool
	}{
		{jose.MLDSA87, "ml-1", false},
		{jose.MLDSA87, "", false},
		{jose.RS256, "rsa-1", true},
		{jose.MLDSA44, "ml-1", true},
		{jose.MLDSA65, "ml-1", true},
	} {
		token := jwt.NewWithClaims(tc.alg, jwt.MapClaims{})
		if tc.kid != "" {
			token.Header["kid"] = tc.kid
		}
		key, err := findPublicKey(token, &parsed)
		if tc.wantErr {
			assert.Error(t, err, tc.alg)
			continue
		}
		require.NoError(t, err, tc.alg)
		_, ok := key.(*mldsa.PublicKey)
		assert.True(t, ok, "ML-DSA-87 must resolve the AKP key, got %T", key)
	}
}
