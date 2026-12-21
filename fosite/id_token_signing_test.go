// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package fosite_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/hydra/v2/fosite"
)

func TestResolveIDTokenSigningAlgorithm(t *testing.T) {
	cfg := fosite.IDTokenSigningConfig{
		AllowedAlgorithms: []string{"RS256", "ML-DSA-44"},
		DefaultAlgorithm:  "RS256",
	}

	t.Run("advertised post-quantum algorithm wins", func(t *testing.T) {
		alg, err := fosite.ResolveIDTokenSigningAlgorithm("ML-DSA-44", cfg)
		require.NoError(t, err)
		assert.Equal(t, "ML-DSA-44", alg)
	})

	t.Run("nothing advertised gets the default, not ML-DSA", func(t *testing.T) {
		alg, err := fosite.ResolveIDTokenSigningAlgorithm("", cfg)
		require.NoError(t, err)
		assert.Equal(t, "RS256", alg)
	})

	t.Run("advertised algorithm outside allowlist fails closed", func(t *testing.T) {
		_, err := fosite.ResolveIDTokenSigningAlgorithm("ES256", cfg)
		require.Error(t, err)
		assert.Contains(t, fosite.ErrorToRFC6749Error(err).HintField, "not allowed")
	})

	t.Run("retired default fails closed", func(t *testing.T) {
		retired := fosite.IDTokenSigningConfig{
			AllowedAlgorithms: []string{"ML-DSA-44"},
			DefaultAlgorithm:  "RS256",
		}
		_, err := fosite.ResolveIDTokenSigningAlgorithm("", retired)
		require.Error(t, err)
	})

	t.Run("empty config defaults to RS256", func(t *testing.T) {
		alg, err := fosite.ResolveIDTokenSigningAlgorithm("", fosite.IDTokenSigningConfig{})
		require.NoError(t, err)
		assert.Equal(t, "RS256", alg)
	})
}
