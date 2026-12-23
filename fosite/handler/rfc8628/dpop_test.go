// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package rfc8628_test

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/hydra/v2/fosite/handler/rfc8628"
	"github.com/ory/hydra/v2/fosite/storage"
)

const testIssuer = "https://issuer.example"

type dpopKey struct {
	priv *mldsa.PrivateKey
	jkt  string
}

func newDPoPKey(t *testing.T) *dpopKey {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	tp, err := (&jose.JSONWebKey{Key: priv.PublicKey(), Algorithm: string(jose.MLDSA87)}).Thumbprint(crypto.SHA512)
	require.NoError(t, err)
	return &dpopKey{priv: priv, jkt: base64.RawURLEncoding.EncodeToString(tp)}
}

var proofCounter int

// proof mints a DPoP proof for htu. mutate may adjust claims before signing;
// deviceCode, when non-empty, is hashed into c_s512.
func (k *dpopKey) proof(t *testing.T, htu, deviceCode string, mutate func(map[string]interface{})) string {
	t.Helper()
	return k.proofWithJWK(t, htu, deviceCode, jose.JSONWebKey{Key: k.priv.PublicKey(), Algorithm: string(jose.MLDSA87), Use: "sig"}, mutate)
}

// cliProof mints a proof shaped like klawu-cli sends: the embedded AKP
// JWK carries alg and use, and the claims also carry exp and nbf (which
// the verifier tolerates and validates). mutate may then break
// individual values.
func (k *dpopKey) cliProof(t *testing.T, htu, deviceCode string, mutate func(map[string]interface{})) string {
	t.Helper()
	return k.proofWithJWK(t, htu, deviceCode,
		jose.JSONWebKey{Key: k.priv.PublicKey(), Algorithm: string(jose.MLDSA87), Use: "sig"},
		func(claims map[string]interface{}) {
			iat := claims["iat"].(int64)
			claims["nbf"] = iat
			claims["exp"] = iat + 120
			if mutate != nil {
				mutate(claims)
			}
		})
}

func (k *dpopKey) proofWithJWK(t *testing.T, htu, deviceCode string, jwk interface{}, mutate func(map[string]interface{})) string {
	t.Helper()
	proofCounter++
	claims := map[string]interface{}{
		"jti": fmt.Sprintf("jti-%d", proofCounter),
		"htm": "POST",
		"htu": htu,
		"iat": time.Now().UTC().Unix(),
	}
	if deviceCode != "" {
		sum := sha512.Sum512([]byte(deviceCode))
		claims["c_s512"] = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	if mutate != nil {
		mutate(claims)
	}
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.MLDSA87, Key: k.priv},
		(&jose.SignerOptions{}).WithType("dpop+jwt").
			WithHeader("jwk", jwk),
	)
	require.NoError(t, err)
	obj, err := signer.Sign(payload)
	require.NoError(t, err)
	compact, err := obj.CompactSerialize()
	require.NoError(t, err)
	return compact
}

func (k *dpopKey) tokenProof(t *testing.T, deviceCode string) string {
	return k.proof(t, testIssuer+"/oauth2/token", deviceCode, nil)
}

func dpopTestConfig(required ...string) *fosite.Config {
	return &fosite.Config{
		AccessTokenIssuer:              testIssuer,
		DeviceDPoPRequiredClients:      required,
		DeviceAndUserCodeLifespan:      time.Minute * 10,
		DeviceAuthTokenPollingInterval: time.Second * 5,
		DeviceVerificationURL:          "https://issuer.example/device",
		AccessTokenLifespan:            time.Hour,
		RefreshTokenLifespan:           time.Hour,
		ScopeStrategy:                  fosite.HierarchicScopeStrategy,
		AudienceMatchingStrategy:       fosite.DefaultAudienceMatchingStrategy,
		RefreshTokenScopes:             []string{"offline"},
	}
}

func ctxWithProofs(proofs ...string) context.Context {
	req := &http.Request{Header: http.Header{}}
	for _, p := range proofs {
		req.Header.Add("DPoP", p)
	}
	return context.WithValue(context.Background(), fosite.RequestContextKey, req)
}

func issueDeviceCode(t *testing.T, store *storage.MemoryStore, cfg *fosite.Config, clientID string, form url.Values, proofs ...string) (*fosite.DeviceResponse, error) {
	t.Helper()
	handler := rfc8628.DeviceAuthHandler{
		Storage:  store,
		Strategy: mockStrategyProvider{strategy: &hmacshaStrategyDefault},
		Config:   cfg,
	}
	req := &fosite.DeviceRequest{Request: fosite.Request{
		Client: &fosite.DefaultClient{
			ID:         clientID,
			GrantTypes: []string{string(fosite.GrantTypeDeviceCode)},
		},
		Session: &fosite.DefaultSession{},
		Form:    form,
	}}
	resp := fosite.NewDeviceResponse()
	err := handler.HandleDeviceEndpointRequest(ctxWithProofs(proofs...), req, resp)
	return resp, err
}

type rateLimitStub struct{ limit bool }

func (s rateLimitStub) ShouldRateLimit(context.Context, string) (bool, error) {
	return s.limit, nil
}

func poll(t *testing.T, store *storage.MemoryStore, cfg *fosite.Config, clientID, code string, rateLimited bool, proofs ...string) (*fosite.AccessRequest, error) {
	t.Helper()
	h := rfc8628.DeviceCodeTokenEndpointHandler{
		Strategy: &mockDeviceCodeStrategyProvider{
			deviceRateLimitStrategy: rateLimitStub{limit: rateLimited},
			deviceCodeStrategy:      &RFC8628HMACSHAStrategy,
			userCodeStrategy:        &RFC8628HMACSHAStrategy,
			coreStrategy:            hmacshaStrategyOAuth,
		},
		Storage: store,
		Config:  cfg,
	}
	areq := &fosite.AccessRequest{
		GrantTypes: fosite.Arguments{string(fosite.GrantTypeDeviceCode)},
		Request: fosite.Request{
			Client: &fosite.DefaultClient{
				ID:         clientID,
				GrantTypes: []string{string(fosite.GrantTypeDeviceCode), "refresh_token"},
			},
			Session:     &fosite.DefaultSession{},
			Form:        url.Values{"device_code": {code}},
			RequestedAt: time.Now().UTC(),
		},
	}
	err := h.HandleTokenEndpointRequest(ctxWithProofs(proofs...), areq)
	return areq, err
}

func setDeviceState(t *testing.T, store *storage.MemoryStore, code string, state fosite.UserCodeState) fosite.DeviceRequester {
	t.Helper()
	sig, err := RFC8628HMACSHAStrategy.DeviceCodeSignature(context.Background(), code)
	require.NoError(t, err)
	ar, err := store.GetDeviceCodeSession(context.Background(), sig, &fosite.DefaultSession{})
	require.NoError(t, err)
	ar.SetUserCodeState(state)
	ar.GrantScope("offline")
	if sess, ok := ar.GetSession().(*fosite.DefaultSession); ok {
		sess.Subject = "user-1"
	}
	return ar
}

func TestDPoPIssuance(t *testing.T) {
	key := newDPoPKey(t)
	other := newDPoPKey(t)

	t.Run("required client without dpop_jkt is rejected and no code is stored", func(t *testing.T) {
		store := storage.NewMemoryStore()
		_, err := issueDeviceCode(t, store, dpopTestConfig("klawu-cli"), "klawu-cli", url.Values{})
		require.ErrorIs(t, err, fosite.ErrInvalidRequest)
		assert.Empty(t, store.DeviceAuths)
	})

	t.Run("malformed and duplicate dpop_jkt are rejected", func(t *testing.T) {
		for _, form := range []url.Values{
			{"dpop_jkt": {"short"}},
			{"dpop_jkt": {key.jkt + "="}},
			{"dpop_jkt": {key.jkt, key.jkt}},
			{"dpop_jkt": {""}},
		} {
			store := storage.NewMemoryStore()
			_, err := issueDeviceCode(t, store, dpopTestConfig(), "any-client", form)
			require.ErrorIs(t, err, fosite.ErrInvalidRequest, form)
			assert.Empty(t, store.DeviceAuths)
		}
	})

	t.Run("opt-in binding is persisted in the stored form", func(t *testing.T) {
		store := storage.NewMemoryStore()
		resp, err := issueDeviceCode(t, store, dpopTestConfig(), "any-client",
			url.Values{"dpop_jkt": {key.jkt}, "dpop_jkt_method": {"S512"}, "client_secret": {"must-not-persist"}})
		require.NoError(t, err)
		ar := setDeviceState(t, store, resp.GetDeviceCode(), fosite.UserCodeUnused)
		assert.Equal(t, key.jkt, ar.GetRequestForm().Get("dpop_jkt"))
		assert.Empty(t, ar.GetRequestForm().Get("client_secret"))
	})

	t.Run("unbound issuance still works", func(t *testing.T) {
		store := storage.NewMemoryStore()
		resp, err := issueDeviceCode(t, store, dpopTestConfig("klawu-cli"), "other-client", url.Values{})
		require.NoError(t, err)
		assert.NotEmpty(t, resp.GetDeviceCode())
	})

	t.Run("matching proof at issuance is accepted and cannot be replayed", func(t *testing.T) {
		store := storage.NewMemoryStore()
		proof := key.proof(t, testIssuer+"/oauth2/device/auth", "", nil)
		_, err := issueDeviceCode(t, store, dpopTestConfig("klawu-cli"), "klawu-cli",
			url.Values{"dpop_jkt": {key.jkt}, "dpop_jkt_method": {"S512"}}, proof)
		require.NoError(t, err)
		_, err = issueDeviceCode(t, store, dpopTestConfig("klawu-cli"), "klawu-cli",
			url.Values{"dpop_jkt": {key.jkt}, "dpop_jkt_method": {"S512"}}, proof)
		require.ErrorIs(t, err, fosite.ErrInvalidDPoPProof)
	})

	t.Run("proof from another key at issuance is invalid_dpop_proof", func(t *testing.T) {
		store := storage.NewMemoryStore()
		proof := other.proof(t, testIssuer+"/oauth2/device/auth", "", nil)
		_, err := issueDeviceCode(t, store, dpopTestConfig(), "any-client",
			url.Values{"dpop_jkt": {key.jkt}, "dpop_jkt_method": {"S512"}}, proof)
		require.ErrorIs(t, err, fosite.ErrInvalidDPoPProof)
		assert.Empty(t, store.DeviceAuths)
	})

	t.Run("proof without dpop_jkt is rejected instead of silently unbound", func(t *testing.T) {
		store := storage.NewMemoryStore()
		proof := key.proof(t, testIssuer+"/oauth2/device/auth", "", nil)
		_, err := issueDeviceCode(t, store, dpopTestConfig(), "any-client", url.Values{}, proof)
		require.ErrorIs(t, err, fosite.ErrInvalidRequest)
	})
}

func TestDPoPPolling(t *testing.T) {
	key := newDPoPKey(t)
	other := newDPoPKey(t)
	cfg := dpopTestConfig("klawu-cli")

	setup := func(t *testing.T, state fosite.UserCodeState) (*storage.MemoryStore, string) {
		t.Helper()
		store := storage.NewMemoryStore()
		resp, err := issueDeviceCode(t, store, cfg, "klawu-cli", url.Values{"dpop_jkt": {key.jkt}, "dpop_jkt_method": {"S512"}})
		require.NoError(t, err)
		setDeviceState(t, store, resp.GetDeviceCode(), state)
		return store, resp.GetDeviceCode()
	}

	t.Run("valid proof learns pending, and each poll consumes its jti", func(t *testing.T) {
		store, code := setup(t, fosite.UserCodeUnused)
		proof := key.tokenProof(t, code)
		_, err := poll(t, store, cfg, "klawu-cli", code, false, proof)
		require.ErrorIs(t, err, fosite.ErrAuthorizationPending)
		_, err = poll(t, store, cfg, "klawu-cli", code, false, proof)
		require.ErrorIs(t, err, fosite.ErrInvalidDPoPProof, "replayed proof")
		_, err = poll(t, store, cfg, "klawu-cli", code, false, key.tokenProof(t, code))
		require.ErrorIs(t, err, fosite.ErrAuthorizationPending, "fresh proof still pending")
	})

	t.Run("missing or malformed proof does not disclose pending", func(t *testing.T) {
		store, code := setup(t, fosite.UserCodeUnused)
		_, err := poll(t, store, cfg, "klawu-cli", code, false)
		require.ErrorIs(t, err, fosite.ErrInvalidDPoPProof)
		_, err = poll(t, store, cfg, "klawu-cli", code, false, "not-a-jwt")
		require.ErrorIs(t, err, fosite.ErrInvalidDPoPProof)
		p := key.tokenProof(t, code)
		_, err = poll(t, store, cfg, "klawu-cli", code, false, p, p)
		require.ErrorIs(t, err, fosite.ErrInvalidDPoPProof, "duplicate header")
	})

	t.Run("wrong key is generic invalid_grant identical to unknown code, grant survives", func(t *testing.T) {
		store, code := setup(t, fosite.UserCodeAccepted)
		_, wrongKeyErr := poll(t, store, cfg, "klawu-cli", code, false, other.tokenProof(t, code))
		require.ErrorIs(t, wrongKeyErr, fosite.ErrInvalidGrant)
		_, unknownErr := poll(t, store, cfg, "klawu-cli", "ory_dc_unknown.unknown", false, other.tokenProof(t, "ory_dc_unknown.unknown"))
		require.ErrorIs(t, unknownErr, fosite.ErrInvalidGrant)
		for _, legacy := range []bool{false, true} {
			render := func(err error) string {
				b, merr := json.Marshal(fosite.ErrorToRFC6749Error(err).
					WithLegacyFormat(legacy).WithExposeDebug(true))
				require.NoError(t, merr)
				return string(b)
			}
			assert.Equal(t, render(unknownErr), render(wrongKeyErr), "legacy=%v", legacy)
		}
		_, err := poll(t, store, cfg, "klawu-cli", code, false, key.tokenProof(t, code))
		require.NoError(t, err, "right key still succeeds after wrong-key poll")
	})

	t.Run("bad c_s512, htu, iat and htm are retryable invalid_dpop_proof", func(t *testing.T) {
		store, code := setup(t, fosite.UserCodeUnused)
		bad := []string{
			key.proof(t, testIssuer+"/oauth2/token", "some-other-code", nil),
			key.proof(t, testIssuer+"/oauth2/token", "", nil),
			key.proof(t, "https://evil.example/oauth2/token", code, nil),
			key.proof(t, testIssuer+"/oauth2/token", code, func(c map[string]interface{}) {
				c["iat"] = time.Now().Add(-2 * time.Minute).Unix()
			}),
			key.proof(t, testIssuer+"/oauth2/token", code, func(c map[string]interface{}) {
				c["iat"] = time.Now().Add(2 * time.Minute).Unix()
			}),
			key.proof(t, testIssuer+"/oauth2/token", code, func(c map[string]interface{}) {
				c["htm"] = "GET"
			}),
			key.proof(t, testIssuer+"/oauth2/token", code, func(c map[string]interface{}) {
				delete(c, "jti")
			}),
		}
		for _, proof := range bad {
			_, err := poll(t, store, cfg, "klawu-cli", code, false, proof)
			require.ErrorIs(t, err, fosite.ErrInvalidDPoPProof)
		}
		_, err := poll(t, store, cfg, "klawu-cli", code, false, key.tokenProof(t, code))
		require.ErrorIs(t, err, fosite.ErrAuthorizationPending, "grant survives bad proofs")
	})

	t.Run("denied is only disclosed to the bound key", func(t *testing.T) {
		store, code := setup(t, fosite.UserCodeRejected)
		_, err := poll(t, store, cfg, "klawu-cli", code, false, other.tokenProof(t, code))
		require.ErrorIs(t, err, fosite.ErrInvalidGrant)
		_, err = poll(t, store, cfg, "klawu-cli", code, false, key.tokenProof(t, code))
		require.ErrorIs(t, err, fosite.ErrAccessDenied)
	})

	t.Run("slow_down is checked before proof verification and discloses no state", func(t *testing.T) {
		store, code := setup(t, fosite.UserCodeUnused)
		_, err := poll(t, store, cfg, "klawu-cli", code, true)
		require.ErrorIs(t, err, fosite.ErrSlowDown)
	})

	t.Run("accepted poll issues tokens carrying the binding", func(t *testing.T) {
		store, code := setup(t, fosite.UserCodeAccepted)
		areq, err := poll(t, store, cfg, "klawu-cli", code, false, key.tokenProof(t, code))
		require.NoError(t, err)
		assert.Equal(t, key.jkt, areq.GetRequestForm().Get("dpop_jkt"))
		assert.Equal(t, key.jkt, fosite.DPoPConfirmationJKT(areq.GetSession()))

		h := rfc8628.DeviceCodeTokenEndpointHandler{
			Strategy: &mockDeviceCodeStrategyProvider{
				deviceRateLimitStrategy: rateLimitStub{},
				deviceCodeStrategy:      &RFC8628HMACSHAStrategy,
				userCodeStrategy:        &RFC8628HMACSHAStrategy,
				coreStrategy:            hmacshaStrategyOAuth,
			},
			Storage: store,
			Config:  cfg,
		}
		resp := fosite.NewAccessResponse()
		require.NoError(t, h.PopulateTokenEndpointResponse(context.Background(), areq, resp))
		assert.NotEmpty(t, resp.GetAccessToken())
		assert.Equal(t, "DPoP", resp.GetTokenType())
		assert.NotEmpty(t, resp.GetExtra("refresh_token"))

		// The stored access and refresh sessions retain the binding.
		require.Len(t, store.AccessTokens, 1)
		for _, stored := range store.AccessTokens {
			assert.Equal(t, key.jkt, stored.GetRequestForm().Get("dpop_jkt"))
			assert.Equal(t, key.jkt, fosite.DPoPConfirmationJKT(stored.GetSession()))
		}
		require.Len(t, store.RefreshTokens, 1)
		for _, stored := range store.RefreshTokens {
			assert.Equal(t, key.jkt, stored.GetRequestForm().Get("dpop_jkt"))
			assert.Equal(t, key.jkt, fosite.DPoPConfirmationJKT(stored.GetSession()))
		}
	})

	t.Run("unbound code still polls without a proof", func(t *testing.T) {
		store := storage.NewMemoryStore()
		resp, err := issueDeviceCode(t, store, cfg, "other-client", url.Values{})
		require.NoError(t, err)
		setDeviceState(t, store, resp.GetDeviceCode(), fosite.UserCodeAccepted)
		_, err = poll(t, store, cfg, "other-client", resp.GetDeviceCode(), false)
		require.NoError(t, err)
	})
}

func TestDPoPCLIProofShape(t *testing.T) {
	key := newDPoPKey(t)
	cfg := dpopTestConfig("klawu-cli")

	setup := func(t *testing.T) (*storage.MemoryStore, string) {
		t.Helper()
		store := storage.NewMemoryStore()
		resp, err := issueDeviceCode(t, store, cfg, "klawu-cli", url.Values{"dpop_jkt": {key.jkt}, "dpop_jkt_method": {"S512"}})
		require.NoError(t, err)
		setDeviceState(t, store, resp.GetDeviceCode(), fosite.UserCodeUnused)
		return store, resp.GetDeviceCode()
	}

	t.Run("cli-shaped proof is accepted at issuance and polling", func(t *testing.T) {
		store := storage.NewMemoryStore()
		proof := key.cliProof(t, testIssuer+"/oauth2/device/auth", "", nil)
		// Pin the shape this test exists for: alg and use inside the JWK.
		headerJSON, err := base64.RawURLEncoding.DecodeString(strings.Split(proof, ".")[0])
		require.NoError(t, err)
		var header struct {
			JWK map[string]string `json:"jwk"`
		}
		require.NoError(t, json.Unmarshal(headerJSON, &header))
		assert.Equal(t, "ML-DSA-87", header.JWK["alg"])
		assert.Equal(t, "sig", header.JWK["use"])
		resp, err := issueDeviceCode(t, store, cfg, "klawu-cli",
			url.Values{"dpop_jkt": {key.jkt}, "dpop_jkt_method": {"S512"}}, proof)
		require.NoError(t, err)
		code := resp.GetDeviceCode()

		setDeviceState(t, store, code, fosite.UserCodeUnused)
		_, err = poll(t, store, cfg, "klawu-cli", code, false,
			key.cliProof(t, testIssuer+"/oauth2/token", code, nil))
		require.ErrorIs(t, err, fosite.ErrAuthorizationPending)

		setDeviceState(t, store, code, fosite.UserCodeAccepted)
		_, err = poll(t, store, cfg, "klawu-cli", code, false,
			key.cliProof(t, testIssuer+"/oauth2/token", code, nil))
		require.NoError(t, err)
	})

	t.Run("bad jwk alg and use are rejected", func(t *testing.T) {
		store, code := setup(t)
		withExpNBF := func(c map[string]interface{}) {
			iat := c["iat"].(int64)
			c["nbf"] = iat
			c["exp"] = iat + 120
		}
		// Raw maps: go-jose refuses to marshal an AKP key whose alg
		// member does not match its parameter set.
		pub := base64.RawURLEncoding.EncodeToString(key.priv.PublicKey().Bytes())
		for _, jwk := range []map[string]interface{}{
			{"kty": "AKP", "pub": pub, "alg": "RS256", "use": "sig"},
			{"kty": "AKP", "pub": pub, "alg": "ML-DSA-65", "use": "sig"},
			{"kty": "AKP", "pub": pub, "alg": "ML-DSA-87", "use": "enc"},
			{"kty": "EC", "crv": "P-256", "x": pub[:43], "y": pub[:43], "alg": "ES256", "use": "sig"},
		} {
			proof := key.proofWithJWK(t, testIssuer+"/oauth2/token", code, jwk, withExpNBF)
			_, err := poll(t, store, cfg, "klawu-cli", code, false, proof)
			require.ErrorIs(t, err, fosite.ErrInvalidDPoPProof, jwk)
		}

		issuanceStore := storage.NewMemoryStore()
		proof := key.proofWithJWK(t, testIssuer+"/oauth2/device/auth", "",
			map[string]interface{}{"kty": "AKP", "pub": pub, "alg": "RS256", "use": "sig"}, withExpNBF)
		_, err := issueDeviceCode(t, issuanceStore, cfg, "klawu-cli",
			url.Values{"dpop_jkt": {key.jkt}, "dpop_jkt_method": {"S512"}}, proof)
		require.ErrorIs(t, err, fosite.ErrInvalidDPoPProof)
		assert.Empty(t, issuanceStore.DeviceAuths)
	})

	t.Run("private and kid jwk parameters are still rejected", func(t *testing.T) {
		store, code := setup(t)
		base := map[string]interface{}{
			"kty": "AKP",
			"pub": base64.RawURLEncoding.EncodeToString(key.priv.PublicKey().Bytes()),
			"alg": "ML-DSA-87", "use": "sig",
		}
		for name, value := range map[string]string{
			"priv": base64.RawURLEncoding.EncodeToString(key.priv.Bytes()),
			"kid":  "key-1",
		} {
			jwk := map[string]interface{}{}
			for k, v := range base {
				jwk[k] = v
			}
			jwk[name] = value
			proof := key.proofWithJWK(t, testIssuer+"/oauth2/token", code, jwk, nil)
			_, err := poll(t, store, cfg, "klawu-cli", code, false, proof)
			require.ErrorIs(t, err, fosite.ErrInvalidDPoPProof, name)
		}
	})

	t.Run("bad exp and nbf are rejected and the grant survives", func(t *testing.T) {
		store, code := setup(t)
		bad := []func(map[string]interface{}){
			func(c map[string]interface{}) { c["exp"] = c["iat"].(int64) - 120 },
			func(c map[string]interface{}) { c["exp"] = c["iat"].(int64) + 301 },
			func(c map[string]interface{}) { c["exp"] = "soon" },
			func(c map[string]interface{}) { c["exp"] = float64(c["iat"].(int64)) + 0.5 },
			func(c map[string]interface{}) { c["nbf"] = c["iat"].(int64) + 120 },
			func(c map[string]interface{}) { c["nbf"] = "now" },
		}
		for _, mutate := range bad {
			proof := key.cliProof(t, testIssuer+"/oauth2/token", code, mutate)
			_, err := poll(t, store, cfg, "klawu-cli", code, false, proof)
			require.ErrorIs(t, err, fosite.ErrInvalidDPoPProof)
		}
		_, err := poll(t, store, cfg, "klawu-cli", code, false,
			key.cliProof(t, testIssuer+"/oauth2/token", code, nil))
		require.ErrorIs(t, err, fosite.ErrAuthorizationPending, "grant survives bad proofs")
	})
}
