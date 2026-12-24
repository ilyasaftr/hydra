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
		AllowedAlgorithms: []string{"ML-DSA-87"},
		DefaultAlgorithm:  "ML-DSA-87",
	}

	t.Run("advertised ML-DSA-87 wins", func(t *testing.T) {
		alg, err := fosite.ResolveIDTokenSigningAlgorithm("ML-DSA-87", cfg)
		require.NoError(t, err)
		assert.Equal(t, "ML-DSA-87", alg)
	})

	t.Run("nothing advertised gets ML-DSA-87", func(t *testing.T) {
		alg, err := fosite.ResolveIDTokenSigningAlgorithm("", cfg)
		require.NoError(t, err)
		assert.Equal(t, "ML-DSA-87", alg)
	})

	// ML-DSA-44/65 and classical algorithms are middle tier / not
	// standard-fallback for ID tokens Klawu signs: all fail closed.
	for _, advertised := range []string{"ML-DSA-44", "ML-DSA-65", "ES256", "RS256", "none"} {
		t.Run("advertised "+advertised+" fails closed", func(t *testing.T) {
			_, err := fosite.ResolveIDTokenSigningAlgorithm(advertised, cfg)
			require.Error(t, err)
		})
	}

	t.Run("config allowing ML-DSA-44 fails closed", func(t *testing.T) {
		bad := fosite.IDTokenSigningConfig{
			AllowedAlgorithms: []string{"ML-DSA-44"},
			DefaultAlgorithm:  "ML-DSA-44",
		}
		_, err := fosite.ResolveIDTokenSigningAlgorithm("ML-DSA-44", bad)
		require.Error(t, err)
	})

	t.Run("empty config defaults to ML-DSA-87", func(t *testing.T) {
		alg, err := fosite.ResolveIDTokenSigningAlgorithm("", fosite.IDTokenSigningConfig{})
		require.NoError(t, err)
		assert.Equal(t, "ML-DSA-87", alg)
	})
}
