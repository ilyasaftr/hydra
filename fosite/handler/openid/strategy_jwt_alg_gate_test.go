// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package openid_test

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/hydra/v2/fosite/handler/openid"
	"github.com/ory/hydra/v2/fosite/token/jwt"
)

type algGateConfig struct {
	fosite.Config
	signing fosite.IDTokenSigningConfig
}

func (c *algGateConfig) GetIDTokenSigningConfig(context.Context) fosite.IDTokenSigningConfig {
	return c.signing
}

// algGateSigner mimics the key-set signer: it selects the key for
// the algorithm pinned in the context and fails closed when the
// set has no such key.
type algGateSigner struct {
	keys map[string]*jose.JSONWebKey
	*jwt.DefaultSigner
}

func newAlgGateSigner(t *testing.T) *algGateSigner {
	t.Helper()
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	s := &algGateSigner{keys: map[string]*jose.JSONWebKey{
		"ML-DSA-87": {Key: mldsaKey, KeyID: "mldsa-1", Algorithm: "ML-DSA-87", Use: "sig"},
	}}
	s.DefaultSigner = &jwt.DefaultSigner{
		GetPrivateKey: func(ctx context.Context) (interface{}, error) {
			alg := jwt.SigningAlgorithmFromContext(ctx)
			key, ok := s.keys[alg]
			if !ok {
				return nil, fosite.ErrServerError.WithHintf("no signing key for algorithm %q", alg)
			}
			return key, nil
		},
	}
	return s
}

func idTokenHeader(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err)
	var header map[string]any
	require.NoError(t, json.Unmarshal(raw, &header))
	return header
}

func TestGenerateIDToken_MLDSA87Only(t *testing.T) {
	strategy := &openid.DefaultStrategy{
		Signer: newAlgGateSigner(t),
		Config: &algGateConfig{
			Config: fosite.Config{MinParameterEntropy: fosite.MinParameterEntropy},
			signing: fosite.IDTokenSigningConfig{
				AllowedAlgorithms: []string{"ML-DSA-87"},
				DefaultAlgorithm:  "ML-DSA-87",
			},
		},
	}

	generate := func(t *testing.T, clientAlg string) (string, error) {
		t.Helper()
		req := fosite.NewAccessRequest(&openid.DefaultSession{
			Claims: &jwt.IDTokenClaims{
				Subject:     "peter",
				AuthTime:    time.Now().UTC(),
				RequestedAt: time.Now().UTC(),
			},
			// A stale kid from consent time must not survive onto
			// a token signed by a different key.
			Headers: &jwt.Headers{Extra: map[string]interface{}{"kid": "stale-kid"}},
		})
		req.Client = &fosite.DefaultOpenIDConnectClient{
			DefaultClient:            &fosite.DefaultClient{ID: "client"},
			IDTokenSignedResponseAlg: clientAlg,
		}
		return strategy.GenerateIDToken(t.Context(), time.Hour, req)
	}

	t.Run("client that advertised ML-DSA-87 gets ML-DSA-87", func(t *testing.T) {
		token, err := generate(t, "ML-DSA-87")
		require.NoError(t, err)
		header := idTokenHeader(t, token)
		assert.Equal(t, "ML-DSA-87", header["alg"])
		assert.Equal(t, "mldsa-1", header["kid"])
	})

	t.Run("client that advertised nothing gets ML-DSA-87", func(t *testing.T) {
		token, err := generate(t, "")
		require.NoError(t, err)
		header := idTokenHeader(t, token)
		assert.Equal(t, "ML-DSA-87", header["alg"])
		assert.Equal(t, "mldsa-1", header["kid"])
	})

	// Middle-tier and classical algorithms fail closed.
	for _, alg := range []string{"ML-DSA-44", "ML-DSA-65", "RS256", "ES256", "none"} {
		t.Run("advertised "+alg+" fails closed", func(t *testing.T) {
			_, err := generate(t, alg)
			require.Error(t, err)
		})
	}
}
