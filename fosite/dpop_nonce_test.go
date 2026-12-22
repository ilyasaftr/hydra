// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package fosite_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	. "github.com/ory/hydra/v2/fosite"
)

func TestDPoPNonceMintVerify(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	rotated := []byte("fedcba9876543210fedcba9876543210")
	htu := "https://issuer.example/oauth2/token"
	now := time.Unix(1_800_000_000, 0).UTC()
	lifetime := 2 * time.Minute
	skew := 5 * time.Second

	nonce := MintDPoPNonce(secret, htu, now)
	assert.True(t, strings.HasPrefix(nonce, "v1."))
	assert.True(t, VerifyDPoPNonce([][]byte{secret}, nonce, htu, now, lifetime, skew))
	// Reusable for the whole lifetime, boundary inclusive.
	assert.True(t, VerifyDPoPNonce([][]byte{secret}, nonce, htu, now.Add(119*time.Second), lifetime, skew))
	assert.True(t, VerifyDPoPNonce([][]byte{secret}, nonce, htu, now.Add(120*time.Second), lifetime, skew))
	assert.False(t, VerifyDPoPNonce([][]byte{secret}, nonce, htu, now.Add(121*time.Second), lifetime, skew))
	// Small future skew is tolerated, more is not.
	assert.True(t, VerifyDPoPNonce([][]byte{secret}, nonce, htu, now.Add(-5*time.Second), lifetime, skew))
	assert.False(t, VerifyDPoPNonce([][]byte{secret}, nonce, htu, now.Add(-6*time.Second), lifetime, skew))
	// Bound to the endpoint URL and to the secret.
	assert.False(t, VerifyDPoPNonce([][]byte{secret}, nonce, "https://issuer.example/oauth2/device/auth", now, lifetime, skew))
	assert.False(t, VerifyDPoPNonce([][]byte{rotated}, nonce, htu, now, lifetime, skew))
	// A nonce minted under a rotated-out secret still verifies.
	old := MintDPoPNonce(rotated, htu, now)
	assert.True(t, VerifyDPoPNonce([][]byte{secret, rotated}, old, htu, now, lifetime, skew))

	for _, bad := range []string{
		"",
		"nonce",
		"v2." + strings.SplitN(nonce, ".", 2)[1],
		nonce + "x",
		strings.Replace(nonce, ".1800000000.", ".1800000001.", 1),
		"v1.notanumber." + strings.Split(nonce, ".")[2],
		"v1.01800000000." + strings.Split(nonce, ".")[2],
	} {
		assert.False(t, VerifyDPoPNonce([][]byte{secret}, bad, htu, now, lifetime, skew), bad)
	}
}

func TestWriteAccessDPoPNonceHeader(t *testing.T) {
	ctx := context.Background()
	secret := []byte("0123456789abcdef0123456789abcdef")
	htu := "https://issuer.example/oauth2/token"

	nonceConfig := func() *Config {
		return &Config{
			AccessTokenIssuer: "https://issuer.example",
			GlobalSecret:      secret,
			DPoP:              DPoPConfig{ReplayProtection: "nonce"},
		}
	}

	t.Run("token error carries a verifiable nonce in nonce mode", func(t *testing.T) {
		f := &Fosite{Config: nonceConfig()}
		rw := httptest.NewRecorder()
		f.WriteAccessError(ctx, rw, &AccessRequest{}, ErrUseDPoPNonce)
		assert.Equal(t, 400, rw.Code)
		assert.Contains(t, rw.Body.String(), `"error":"use_dpop_nonce"`)
		nonce := rw.Header().Get(DPoPNonceHeader)
		require.NotEmpty(t, nonce)
		assert.True(t, VerifyDPoPNonce([][]byte{secret}, nonce, htu, time.Now().UTC(), 2*time.Minute, 5*time.Second))
	})

	t.Run("pending poll error also carries a fresh nonce", func(t *testing.T) {
		f := &Fosite{Config: nonceConfig()}
		rw := httptest.NewRecorder()
		f.WriteAccessError(ctx, rw, &AccessRequest{}, ErrAuthorizationPending)
		assert.NotEmpty(t, rw.Header().Get(DPoPNonceHeader))
	})

	t.Run("device authorization error carries no nonce", func(t *testing.T) {
		f := &Fosite{Config: nonceConfig()}
		rw := httptest.NewRecorder()
		f.WriteAccessError(ctx, rw, &DeviceRequest{}, ErrInvalidRequest)
		assert.Empty(t, rw.Header().Get(DPoPNonceHeader))
	})

	t.Run("no nonce header in jti mode", func(t *testing.T) {
		cfg := nonceConfig()
		cfg.DPoP.ReplayProtection = "jti"
		f := &Fosite{Config: cfg}
		rw := httptest.NewRecorder()
		f.WriteAccessError(ctx, rw, &AccessRequest{}, ErrAuthorizationPending)
		assert.Empty(t, rw.Header().Get(DPoPNonceHeader))
	})

	t.Run("success response carries a nonce in nonce mode", func(t *testing.T) {
		f := &Fosite{Config: nonceConfig()}
		rw := httptest.NewRecorder()
		f.WriteAccessResponse(ctx, rw, &AccessRequest{}, NewAccessResponse())
		assert.Equal(t, 200, rw.Code)
		assert.NotEmpty(t, rw.Header().Get(DPoPNonceHeader))
	})
}
