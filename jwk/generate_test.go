// Copyright © 2022 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package jwk

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/ory/hydra/v2/fosite/token/jwt"
	"github.com/ory/x/josex"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGenerateJWK(t *testing.T) {
	t.Parallel()
	jwks, err := GenerateJWK(jose.MLDSA87, "", "")
	require.NoError(t, err)
	assert.NotEmpty(t, jwks.Keys[0].KeyID)
	assert.EqualValues(t, jose.MLDSA87, jwks.Keys[0].Algorithm)
	assert.EqualValues(t, "sig", jwks.Keys[0].Use)

	// Private AKP JWK survives JSON round trip (DB storage shape),
	// and the public half is an AKP key with no private material.
	raw, err := json.Marshal(jwks)
	require.NoError(t, err)
	var parsed jose.JSONWebKeySet
	require.NoError(t, json.Unmarshal(raw, &parsed))
	pub := josex.ToPublicKey(&parsed.Keys[0])
	assert.True(t, pub.IsPublic())
	pubRaw, err := json.Marshal(pub)
	require.NoError(t, err)
	assert.Contains(t, string(pubRaw), `"kty":"AKP"`)
	assert.NotContains(t, string(pubRaw), `"priv"`)
}

// Classical and middle-tier algorithms are not generated.
func TestGenerateJWKRejectsNonMLDSA87(t *testing.T) {
	t.Parallel()
	for _, alg := range []jose.SignatureAlgorithm{jose.MLDSA44, jose.MLDSA65, jose.RS256, jose.ES256, jose.EdDSA} {
		_, err := GenerateJWK(alg, "", "")
		assert.Error(t, err, alg)
	}
}

// ID-token signing with an ML-DSA-87 key through the default signer,
// including validation and decode of the produced token.
func TestMLDSA87Signing(t *testing.T) {
	t.Parallel()
	jwks, err := GenerateJWK(jose.MLDSA87, "ml-1", "sig")
	require.NoError(t, err)
	signer := &jwt.DefaultSigner{
		GetPrivateKey: func(context.Context) (interface{}, error) {
			return &jwks.Keys[0], nil
		},
	}
	raw, _, err := signer.Generate(context.Background(),
		jwt.MapClaims{"sub": "user-1", "iss": "https://issuer.example"},
		&jwt.Headers{Extra: map[string]interface{}{"kid": "ml-1"}})
	require.NoError(t, err)
	assert.Greater(t, len(raw), 6000)

	_, err = signer.Validate(context.Background(), raw)
	require.NoError(t, err)
	token, err := signer.Decode(context.Background(), raw)
	require.NoError(t, err)
	assert.Equal(t, jose.MLDSA87, token.Method)
	assert.Equal(t, "user-1", token.Claims["sub"])
}
