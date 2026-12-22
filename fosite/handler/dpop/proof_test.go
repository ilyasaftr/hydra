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
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/hydra/v2/fosite/handler/dpop"
)

type memoryBlacklist struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (m *memoryBlacklist) SetClientAssertionJWT(_ context.Context, jti string, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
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
	t.Run("unknown replay mode fails closed", func(t *testing.T) {
		proof := signProof(t, key, proofClaims(now, "code-1"))
		cfg := &fosite.Config{DPoP: fosite.DPoPConfig{ReplayProtection: "bogus"}}
		assert.Error(t, dpop.VerifyProof(ctx, freshStore(), cfg, []string{proof}, exp, now))
	})
	t.Run("nonce claim tolerated in jti mode", func(t *testing.T) {
		// Rolling replay_protection back from nonce to jti must not
		// strand a client that still echoes a stored nonce.
		claims := proofClaims(now, "code-1")
		claims["nonce"] = "v1.123.whatever"
		proof := signProof(t, key, claims)
		require.NoError(t, dpop.VerifyProof(ctx, freshStore(), &fosite.Config{}, []string{proof}, exp, now))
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

func TestVerifyProofNonceMode(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	secret := []byte("0123456789abcdef0123456789abcdef")
	htu := "https://issuer.example/oauth2/token"
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	other, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	exp := dpop.Expectation{
		HTU:             htu,
		BoundJKT:        thumbprint(t, key.PublicKey()),
		Code:            "code-1",
		RequireCodeHash: true,
		RequireNonce:    true,
	}
	cfg := &fosite.Config{
		GlobalSecret: secret,
		DPoP:         fosite.DPoPConfig{ReplayProtection: "nonce"},
	}
	nonce := fosite.MintDPoPNonce(secret, htu, now)
	proofWith := func(priv *mldsa.PrivateKey, jti, nonceClaim string) string {
		claims := proofClaims(now, "code-1")
		claims["jti"] = jti
		if nonceClaim != "" {
			claims["nonce"] = nonceClaim
		}
		return signProof(t, priv, claims)
	}

	store := &memoryBlacklist{seen: map[string]bool{}}

	// No nonce: challenge, and the jti is not consumed, so the retry
	// with the issued nonce may reuse it.
	err = dpop.VerifyProof(ctx, store, cfg, []string{proofWith(key, "jti-1", "")}, exp, now)
	assert.ErrorIs(t, err, dpop.ErrUseNonce)
	assert.ErrorIs(t, dpop.MapProofError(err), fosite.ErrUseDPoPNonce)
	require.NoError(t, dpop.VerifyProof(ctx, store, cfg, []string{proofWith(key, "jti-1", nonce)}, exp, now))

	// The nonce is reusable: a second proof with a fresh jti and the
	// same nonce passes, but replaying the first proof does not.
	require.NoError(t, dpop.VerifyProof(ctx, store, cfg, []string{proofWith(key, "jti-2", nonce)}, exp, now))
	err = dpop.VerifyProof(ctx, store, cfg, []string{proofWith(key, "jti-1", nonce)}, exp, now)
	assert.ErrorIs(t, err, dpop.ErrReplay)

	// Parallel requests share one nonce; only jtis differ.
	parallelProofs := make([]string, 8)
	for i := range parallelProofs {
		parallelProofs[i] = proofWith(key, fmt.Sprintf("parallel-%d", i), nonce)
	}
	var wg sync.WaitGroup
	errs := make([]error, len(parallelProofs))
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = dpop.VerifyProof(ctx, store, cfg, []string{parallelProofs[i]}, exp, now)
		}()
	}
	wg.Wait()
	for _, err := range errs {
		require.NoError(t, err)
	}

	// jti consumption is thumbprint-namespaced: another key may use
	// the same jti string without colliding.
	otherExp := exp
	otherExp.BoundJKT = thumbprint(t, other.PublicKey())
	require.NoError(t, dpop.VerifyProof(ctx, store, cfg, []string{proofWith(other, "jti-1", nonce)}, otherExp, now))

	// A wrong key without a nonce gets no challenge: the generic
	// wrong-key error, so redemption is not a code oracle.
	err = dpop.VerifyProof(ctx, store, cfg, []string{proofWith(other, "jti-3", "")}, exp, now)
	assert.ErrorIs(t, err, dpop.ErrWrongKey)

	// Stale, foreign-endpoint, and tampered nonces all challenge.
	stale := fosite.MintDPoPNonce(secret, htu, now.Add(-121*time.Second))
	err = dpop.VerifyProof(ctx, store, cfg, []string{proofWith(key, "jti-4", stale)}, exp, now)
	assert.ErrorIs(t, err, dpop.ErrUseNonce)
	foreign := fosite.MintDPoPNonce(secret, "https://issuer.example/oauth2/device/auth", now)
	err = dpop.VerifyProof(ctx, store, cfg, []string{proofWith(key, "jti-5", foreign)}, exp, now)
	assert.ErrorIs(t, err, dpop.ErrUseNonce)
	err = dpop.VerifyProof(ctx, store, cfg, []string{proofWith(key, "jti-6", nonce+"x")}, exp, now)
	assert.ErrorIs(t, err, dpop.ErrUseNonce)

	// A nonce near the end of its 2m window still passes.
	aging := fosite.MintDPoPNonce(secret, htu, now.Add(-119*time.Second))
	require.NoError(t, dpop.VerifyProof(ctx, store, cfg, []string{proofWith(key, "jti-7", aging)}, exp, now))

	// Nonce mode without a system secret fails closed.
	noSecret := &fosite.Config{DPoP: fosite.DPoPConfig{ReplayProtection: "nonce"}}
	err = dpop.VerifyProof(ctx, store, noSecret, []string{proofWith(key, "jti-8", nonce)}, exp, now)
	assert.ErrorIs(t, err, dpop.ErrStorage)
}

func TestVerifyBoundRefresh(t *testing.T) {
	now := time.Now().UTC()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	other, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	jkt := thumbprint(t, key.PublicKey())
	cfg := &fosite.Config{
		AccessTokenIssuer:   "https://issuer.example",
		DPoPRequiredClients: []string{"klawu-cli"},
	}
	store := &memoryBlacklist{seen: map[string]bool{}}
	client := &fosite.DefaultClient{ID: "third-party"}
	ctxWithProof := func(proof string) context.Context {
		req := &http.Request{Header: http.Header{}}
		if proof != "" {
			req.Header.Set(dpop.Header, proof)
		}
		return context.WithValue(context.Background(), fosite.RequestContextKey, req)
	}
	refreshClaims := func(jti string) map[string]any {
		return map[string]any{
			"jti": jti, "htm": "POST",
			"htu": "https://issuer.example/oauth2/token", "iat": now.Unix(),
		}
	}

	// No proof: rejected, token not consumed.
	err = dpop.VerifyBoundRefresh(ctxWithProof(""), store, cfg, client, jkt)
	assert.ErrorIs(t, err, fosite.ErrInvalidDPoPProof)
	// Wrong key: generic invalid_grant, no oracle.
	err = dpop.VerifyBoundRefresh(
		ctxWithProof(signProof(t, other, refreshClaims("jti-wrong"))), store, cfg, client, jkt)
	assert.ErrorIs(t, err, fosite.ErrInvalidGrant)
	// Right key: accepted.
	require.NoError(t, dpop.VerifyBoundRefresh(
		ctxWithProof(signProof(t, key, refreshClaims("jti-right"))), store, cfg, client, jkt))
	// Gated first-party client: exempt, its gate verifies the proof.
	require.NoError(t, dpop.VerifyBoundRefresh(
		ctxWithProof(""), store, cfg, &fosite.DefaultClient{ID: "klawu-cli"}, jkt))
	// Unbound refresh token: no proof needed.
	require.NoError(t, dpop.VerifyBoundRefresh(ctxWithProof(""), store, cfg, client, ""))
}
