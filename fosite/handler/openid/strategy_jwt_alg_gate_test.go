// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package openid_test

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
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
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	s := &algGateSigner{keys: map[string]*jose.JSONWebKey{
		"RS256":     {Key: rsaKey, KeyID: "rsa-1", Algorithm: "RS256", Use: "sig"},
		"ML-DSA-44": {Key: mldsaKey, KeyID: "mldsa-1", Algorithm: "ML-DSA-44", Use: "sig"},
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

func TestGenerateIDToken_RPReadinessGate(t *testing.T) {
	strategy := &openid.DefaultStrategy{
		Signer: newAlgGateSigner(t),
		Config: &algGateConfig{
			Config: fosite.Config{MinParameterEntropy: fosite.MinParameterEntropy},
			signing: fosite.IDTokenSigningConfig{
				AllowedAlgorithms: []string{"RS256", "ML-DSA-44"},
				DefaultAlgorithm:  "RS256",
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

	t.Run("client that advertised ML-DSA-44 gets ML-DSA-44", func(t *testing.T) {
		token, err := generate(t, "ML-DSA-44")
		require.NoError(t, err)
		header := idTokenHeader(t, token)
		assert.Equal(t, "ML-DSA-44", header["alg"])
		assert.Equal(t, "mldsa-1", header["kid"])
	})

	t.Run("client that advertised nothing gets RS256 default", func(t *testing.T) {
		token, err := generate(t, "")
		require.NoError(t, err)
		header := idTokenHeader(t, token)
		assert.Equal(t, "RS256", header["alg"])
		assert.Equal(t, "rsa-1", header["kid"])
	})

	t.Run("advertised algorithm outside allowlist fails closed", func(t *testing.T) {
		_, err := generate(t, "ES256")
		require.Error(t, err)
		assert.Contains(t, fosite.ErrorToRFC6749Error(err).HintField, "not allowed")
	})
}
