// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/ory/hydra/v2/client"
	"github.com/ory/hydra/v2/driver/config"
	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/hydra/v2/fosite/handler/openid"
	"github.com/ory/hydra/v2/fosite/token/jwt"
	"github.com/ory/hydra/v2/internal/testhelpers"
	hydraoauth2 "github.com/ory/hydra/v2/oauth2"
)

// TestDeviceCodeDPoPBinding is the stolen-device-code scenario end to end:
// klawu-cli must bind its device code to a DPoP key, a thief who only has
// the device_code learns nothing and gets no tokens, and the issued tokens
// carry cnf.jkt in introspection, including after refresh.
func TestDeviceCodeDPoPBinding(t *testing.T) {
	ctx := context.Background()
	reg := testhelpers.NewRegistryMemory(t)
	publicTS, adminTS := testhelpers.NewOAuth2Server(ctx, t, reg)
	reg.Config().MustSet(ctx, config.KeyDeviceDPoPRequiredClients, []string{"klawu-cli"})

	c := &client.Client{
		ID:                      "klawu-cli",
		GrantTypes:              []string{string(fosite.GrantTypeDeviceCode), string(fosite.GrantTypeRefreshToken)},
		Scope:                   "hydra offline",
		TokenEndpointAuthMethod: "none",
	}
	require.NoError(t, reg.ClientManager().CreateClient(ctx, c))

	newKey := func() (*mldsa.PrivateKey, string) {
		priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)
		tp, err := (&jose.JSONWebKey{Key: priv.PublicKey(), Algorithm: string(jose.MLDSA44)}).Thumbprint(crypto.SHA256)
		require.NoError(t, err)
		return priv, base64.RawURLEncoding.EncodeToString(tp)
	}
	deviceKey, jkt := newKey()
	thiefKey, _ := newKey()

	jti := 0
	proof := func(priv *mldsa.PrivateKey, htu, deviceCode string) string {
		jti++
		claims := map[string]interface{}{
			"jti": fmt.Sprintf("e2e-%d", jti),
			"htm": "POST",
			"htu": htu,
			"iat": time.Now().UTC().Unix(),
		}
		if deviceCode != "" {
			sum := sha256.Sum256([]byte(deviceCode))
			claims["c_s256"] = base64.RawURLEncoding.EncodeToString(sum[:])
		}
		payload, err := json.Marshal(claims)
		require.NoError(t, err)
		signer, err := jose.NewSigner(
			jose.SigningKey{Algorithm: jose.MLDSA44, Key: priv},
			(&jose.SignerOptions{}).WithType("dpop+jwt").
				WithHeader("jwk", jose.JSONWebKey{Key: priv.PublicKey(), Algorithm: string(jose.MLDSA44), Use: "sig"}),
		)
		require.NoError(t, err)
		obj, err := signer.Sign(payload)
		require.NoError(t, err)
		compact, err := obj.CompactSerialize()
		require.NoError(t, err)
		return compact
	}

	post := func(path string, form url.Values, dpopProof string) (int, gjson.Result) {
		req, err := http.NewRequest(http.MethodPost, publicTS.URL+path, strings.NewReader(form.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if dpopProof != "" {
			req.Header.Set("DPoP", dpopProof)
		}
		res, err := publicTS.Client().Do(req)
		require.NoError(t, err)
		defer res.Body.Close() //nolint:errcheck
		body, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		return res.StatusCode, gjson.ParseBytes(body)
	}
	deviceAuth := func(form url.Values, dpopProof string) (int, gjson.Result) {
		form.Set("client_id", "klawu-cli")
		form.Set("scope", "hydra offline")
		return post("/oauth2/device/auth", form, dpopProof)
	}
	poll := func(code, dpopProof string) (int, gjson.Result) {
		return post("/oauth2/token", url.Values{
			"grant_type":  {string(fosite.GrantTypeDeviceCode)},
			"device_code": {code},
			"client_id":   {"klawu-cli"},
		}, dpopProof)
	}
	tokenProof := func(priv *mldsa.PrivateKey, code string) string {
		return proof(priv, publicTS.URL+"/oauth2/token", code)
	}

	// The required client cannot get an unbound code.
	status, body := deviceAuth(url.Values{}, "")
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_request", body.Get("error").Str)

	// Bound issuance, with a proof from the bound key.
	status, body = deviceAuth(url.Values{"dpop_jkt": {jkt}},
		proof(deviceKey, publicTS.URL+"/oauth2/device/auth", ""))
	require.Equal(t, http.StatusOK, status, body.Raw)
	code := body.Get("device_code").Str
	require.NotEmpty(t, code)

	// The thief has the code but not the key: no state, no tokens, and the
	// wrong-key error is the generic invalid_grant.
	status, body = poll(code, "")
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_dpop_proof", body.Get("error").Str)
	status, body = poll(code, tokenProof(thiefKey, code))
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", body.Get("error").Str)

	// The device itself learns the request is pending.
	status, body = poll(code, tokenProof(deviceKey, code))
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "authorization_pending", body.Get("error").Str)

	// Approve the request the way the consent flow does.
	sig, err := reg.DeviceCodeStrategy().DeviceCodeSignature(ctx, code)
	require.NoError(t, err)
	ar, err := reg.OAuth2Storage().GetDeviceCodeSession(ctx, sig, &hydraoauth2.Session{})
	require.NoError(t, err)
	ar.SetUserCodeState(fosite.UserCodeAccepted)
	ar.GrantScope("hydra")
	ar.GrantScope("offline")
	if sess, ok := ar.GetSession().(*hydraoauth2.Session); ok {
		// Mirror what the consent flow writes into the session on accept.
		sess.DefaultSession = &openid.DefaultSession{
			Claims:    &jwt.IDTokenClaims{Subject: "user-1"},
			Headers:   &jwt.Headers{},
			Subject:   "user-1",
			ExpiresAt: sess.ExpiresAt,
		}
		sess.Extra = map[string]interface{}{}
	}
	require.NoError(t, reg.OAuth2Storage().UpdateDeviceCodeSessionBySignature(ctx, sig, ar))

	// Even approved, the thief gets nothing and does not burn the code.
	status, body = poll(code, tokenProof(thiefKey, code))
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", body.Get("error").Str)

	status, body = poll(code, tokenProof(deviceKey, code))
	require.Equal(t, http.StatusOK, status, body.Raw)
	assert.Equal(t, "DPoP", body.Get("token_type").Str)
	accessToken := body.Get("access_token").Str
	refreshToken := body.Get("refresh_token").Str
	require.NotEmpty(t, accessToken)
	require.NotEmpty(t, refreshToken)

	introspected := testhelpers.IntrospectToken(t, accessToken, adminTS)
	require.True(t, introspected.Get("active").Bool(), introspected.Raw)
	assert.Equal(t, jkt, introspected.Get("cnf.jkt").Str)
	assert.Equal(t, "DPoP", introspected.Get("token_type").Str)

	// Replaying the used code without the key must not revoke the tokens.
	status, body = poll(code, tokenProof(thiefKey, code))
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", body.Get("error").Str)
	introspected = testhelpers.IntrospectToken(t, accessToken, adminTS)
	assert.True(t, introspected.Get("active").Bool(), introspected.Raw)

	// Refresh retains the binding.
	status, body = post("/oauth2/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {"klawu-cli"},
	}, "")
	require.Equal(t, http.StatusOK, status, body.Raw)
	assert.Equal(t, "DPoP", body.Get("token_type").Str)
	refreshed := testhelpers.IntrospectToken(t, body.Get("access_token").Str, adminTS)
	require.True(t, refreshed.Get("active").Bool(), refreshed.Raw)
	assert.Equal(t, jkt, refreshed.Get("cnf.jkt").Str)
	assert.Equal(t, "DPoP", refreshed.Get("token_type").Str)
}
