// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package dpop_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/hydra/v2/fosite/handler/dpop"
)

type memoryBlacklist struct{ seen map[string]bool }

func (m *memoryBlacklist) SetClientAssertionJWT(_ context.Context, jti string, _ time.Time) error {
	if m.seen[jti] {
		return fosite.ErrJTIKnown
	}
	m.seen[jti] = true
	return nil
}

func thumbprint(t *testing.T, pub *mldsa.PublicKey) string {
	t.Helper()
	thumb, err := (&jose.JSONWebKey{Key: pub, Algorithm: dpop.Algorithm}).Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(thumb)
}

func signProof(t *testing.T, key *mldsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	pub := jose.JSONWebKey{Key: key.PublicKey(), Algorithm: dpop.Algorithm, Use: "sig"}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.MLDSA44, Key: key},
		(&jose.SignerOptions{}).WithType("dpop+jwt").WithHeader("jwk", pub),
	)
	require.NoError(t, err)
	obj, err := signer.Sign(payload)
	require.NoError(t, err)
	proof, err := obj.CompactSerialize()
	require.NoError(t, err)
	return proof
}

func proofClaims(now time.Time, code string) map[string]any {
	sum := sha256.Sum256([]byte(code))
	return map[string]any{
		"jti":    "jti-1",
		"htm":    "POST",
		"htu":    "https://issuer.example/oauth2/token",
		"iat":    now.Unix(),
		"c_s256": base64.RawURLEncoding.EncodeToString(sum[:]),
	}
}

func TestVerifyProofMLDSA44(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	exp := dpop.Expectation{
		HTU:             "https://issuer.example/oauth2/token",
		BoundJKT:        thumbprint(t, key.PublicKey()),
		Code:            "code-1",
		RequireCodeHash: true,
	}
	proof := signProof(t, key, proofClaims(now, "code-1"))
	// ML-DSA-44 proof must fit the 8 KiB header cap.
	assert.LessOrEqual(t, len(proof), 8<<10)
	t.Logf("ML-DSA-44 DPoP proof size: %d bytes", len(proof))

	store := &memoryBlacklist{seen: map[string]bool{}}
	require.NoError(t, dpop.VerifyProof(ctx, store, &fosite.Config{}, []string{proof}, exp, now))
	// Replay of the same jti is rejected.
	err = dpop.VerifyProof(ctx, store, &fosite.Config{}, []string{proof}, exp, now)
	assert.ErrorIs(t, err, dpop.ErrReplay)
}

func TestVerifyProofRejects(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	other, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	exp := dpop.Expectation{
		HTU:             "https://issuer.example/oauth2/token",
		BoundJKT:        thumbprint(t, key.PublicKey()),
		Code:            "code-1",
		RequireCodeHash: true,
	}
	freshStore := func() *memoryBlacklist { return &memoryBlacklist{seen: map[string]bool{}} }

	t.Run("wrong key", func(t *testing.T) {
		proof := signProof(t, other, proofClaims(now, "code-1"))
		err := dpop.VerifyProof(ctx, freshStore(), &fosite.Config{}, []string{proof}, exp, now)
		assert.ErrorIs(t, err, dpop.ErrWrongKey)
	})
	t.Run("c_s256 mismatch", func(t *testing.T) {
		proof := signProof(t, key, proofClaims(now, "other-code"))
		assert.Error(t, dpop.VerifyProof(ctx, freshStore(), &fosite.Config{}, []string{proof}, exp, now))
	})
	t.Run("iat too old", func(t *testing.T) {
		proof := signProof(t, key, proofClaims(now.Add(-61*time.Second), "code-1"))
		assert.Error(t, dpop.VerifyProof(ctx, freshStore(), &fosite.Config{}, []string{proof}, exp, now))
	})
	t.Run("iat beyond 5s skew", func(t *testing.T) {
		proof := signProof(t, key, proofClaims(now.Add(6*time.Second), "code-1"))
		assert.Error(t, dpop.VerifyProof(ctx, freshStore(), &fosite.Config{}, []string{proof}, exp, now))
	})
	t.Run("iat within 5s skew", func(t *testing.T) {
		proof := signProof(t, key, proofClaims(now.Add(4*time.Second), "code-1"))
		require.NoError(t, dpop.VerifyProof(ctx, freshStore(), &fosite.Config{}, []string{proof}, exp, now))
	})
	t.Run("disabled", func(t *testing.T) {
		proof := signProof(t, key, proofClaims(now, "code-1"))
		cfg := &fosite.Config{DPoP: fosite.DPoPConfig{Enabled: false}, DPoPEnabledSet: true}
		err := dpop.VerifyProof(ctx, freshStore(), cfg, []string{proof}, exp, now)
		assert.ErrorIs(t, err, dpop.ErrDisabled)
	})
	t.Run("nonce replay mode fails closed", func(t *testing.T) {
		proof := signProof(t, key, proofClaims(now, "code-1"))
		cfg := &fosite.Config{DPoP: fosite.DPoPConfig{ReplayProtection: "nonce"}}
		assert.Error(t, dpop.VerifyProof(ctx, freshStore(), cfg, []string{proof}, exp, now))
	})
	t.Run("ES256 in allowlist fails closed", func(t *testing.T) {
		proof := signProof(t, key, proofClaims(now, "code-1"))
		cfg := &fosite.Config{DPoP: fosite.DPoPConfig{AllowedAlgorithms: []string{"ES256"}}}
		assert.Error(t, dpop.VerifyProof(ctx, freshStore(), cfg, []string{proof}, exp, now))
	})
	t.Run("oversized", func(t *testing.T) {
		proof := signProof(t, key, proofClaims(now, "code-1")) + strings.Repeat("A", 8<<10)
		assert.Error(t, dpop.VerifyProof(ctx, freshStore(), &fosite.Config{}, []string{proof}, exp, now))
	})
	t.Run("ES256 proof rejected", func(t *testing.T) {
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		payload, err := json.Marshal(proofClaims(now, "code-1"))
		require.NoError(t, err)
		pub := jose.JSONWebKey{Key: &ecKey.PublicKey, Algorithm: string(jose.ES256), Use: "sig"}
		signer, err := jose.NewSigner(
			jose.SigningKey{Algorithm: jose.ES256, Key: ecKey},
			(&jose.SignerOptions{}).WithType("dpop+jwt").WithHeader("jwk", pub),
		)
		require.NoError(t, err)
		obj, err := signer.Sign(payload)
		require.NoError(t, err)
		proof, err := obj.CompactSerialize()
		require.NoError(t, err)
		assert.Error(t, dpop.VerifyProof(ctx, freshStore(), &fosite.Config{}, []string{proof}, exp, now))
	})
	t.Run("storage failure fails closed", func(t *testing.T) {
		proof := signProof(t, key, proofClaims(now, "code-1"))
		err := dpop.VerifyProof(ctx, struct{}{}, &fosite.Config{}, []string{proof}, exp, now)
		assert.True(t, errors.Is(err, dpop.ErrStorage))
	})
}
