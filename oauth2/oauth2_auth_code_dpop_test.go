// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/sha512"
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

	hydra "github.com/ory/hydra-client-go/v2"
	"github.com/ory/hydra/v2/client"
	"github.com/ory/hydra/v2/driver/config"
	"github.com/ory/hydra/v2/internal/testhelpers"
)

// assertIntrospectionCnfJKT pins the admin introspection cnf member name:
// exactly "jkt#S512" carrying the SHA-512 thumbprint, with no legacy "jkt"
// member alongside it.
func assertIntrospectionCnfJKT(t *testing.T, introspected gjson.Result, jkt string) {
	t.Helper()
	cnf := introspected.Get("cnf").Map()
	require.Len(t, cnf, 1, introspected.Raw)
	assert.Equal(t, jkt, cnf["jkt#S512"].Str, introspected.Raw)
	_, legacy := cnf["jkt"]
	assert.False(t, legacy, introspected.Raw)
}

// TestAuthCodeDPoPBinding is the stolen-authorization-code scenario end to
// end, through the real login and consent redirects: klawu-cli must bind
// its authorization code to a DPoP key with dpop_jkt (RFC 9449 section
// 10), a thief who only has the code and the PKCE verifier learns nothing
// and gets no tokens, failed proofs do not consume the code, and the
// issued tokens carry cnf jkt#S512 in introspection, including after refresh.
// The required list is set through the legacy device-only config key, as
// in the live configuration, proving it now covers the authorize
// endpoint too.
func TestAuthCodeDPoPBinding(t *testing.T) {
	ctx := context.Background()
	reg := testhelpers.NewRegistryMemory(t)
	publicTS, adminTS := testhelpers.NewOAuth2Server(ctx, t, reg)
	reg.Config().MustSet(ctx, config.KeyDeviceDPoPRequiredClients, []string{"klawu-cli"})
	reg.Config().MustSet(ctx, config.KeyPKCEEnforcedForPublicClients, true)
	reg.Config().MustSet(ctx, config.KeyAccessTokenLifespan, time.Hour)
	reg.Config().MustSet(ctx, config.KeyRefreshTokenLifespan, time.Hour)

	callbackURL := testhelpers.NewCallbackURL(t, "callback", testhelpers.HTTPServerNotImplementedHandler)
	for _, id := range []string{"klawu-cli", "other-app"} {
		require.NoError(t, reg.ClientManager().CreateClient(ctx, &client.Client{
			ID:                      id,
			RedirectURIs:            []string{callbackURL},
			ResponseTypes:           []string{"code"},
			GrantTypes:              []string{"authorization_code", "refresh_token"},
			Scope:                   "hydra offline openid",
			TokenEndpointAuthMethod: "none",
		}))
	}

	adminClient := hydra.NewAPIClient(hydra.NewConfiguration())
	adminClient.GetConfig().Servers = hydra.ServerConfigurations{{URL: adminTS.URL}}

	// The login and consent UIs accept everything and record the original
	// request URL, so the test can prove dpop_jkt survives the redirects.
	var loginRequestURLs, consentRequestURLs []string
	testhelpers.NewLoginConsentUI(t, reg.Config(),
		func(w http.ResponseWriter, r *http.Request) {
			rr, _, err := adminClient.OAuth2API.GetOAuth2LoginRequest(ctx).
				LoginChallenge(r.URL.Query().Get("login_challenge")).Execute()
			require.NoError(t, err)
			loginRequestURLs = append(loginRequestURLs, rr.RequestUrl)
			v, _, err := adminClient.OAuth2API.AcceptOAuth2LoginRequest(ctx).
				LoginChallenge(r.URL.Query().Get("login_challenge")).
				AcceptOAuth2LoginRequest(hydra.AcceptOAuth2LoginRequest{
					Subject:  "user-1",
					Remember: new(false),
				}).Execute()
			require.NoError(t, err)
			http.Redirect(w, r, v.RedirectTo, http.StatusFound)
		},
		func(w http.ResponseWriter, r *http.Request) {
			rr, _, err := adminClient.OAuth2API.GetOAuth2ConsentRequest(ctx).
				ConsentChallenge(r.URL.Query().Get("consent_challenge")).Execute()
			require.NoError(t, err)
			require.NotNil(t, rr.RequestUrl)
			consentRequestURLs = append(consentRequestURLs, *rr.RequestUrl)
			v, _, err := adminClient.OAuth2API.AcceptOAuth2ConsentRequest(ctx).
				ConsentChallenge(r.URL.Query().Get("consent_challenge")).
				AcceptOAuth2ConsentRequest(hydra.AcceptOAuth2ConsentRequest{
					GrantScope:               rr.RequestedScope,
					GrantAccessTokenAudience: rr.RequestedAccessTokenAudience,
					Remember:                 new(false),
					Session: &hydra.AcceptOAuth2ConsentRequestSession{
						AccessToken: map[string]interface{}{"foo": "bar"},
						IdToken:     map[string]interface{}{},
					},
				}).Execute()
			require.NoError(t, err)
			http.Redirect(w, r, v.RedirectTo, http.StatusFound)
		},
	)

	newKey := func() (*mldsa.PrivateKey, string) {
		priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
		require.NoError(t, err)
		tp, err := (&jose.JSONWebKey{Key: priv.PublicKey(), Algorithm: string(jose.MLDSA87)}).Thumbprint(crypto.SHA512)
		require.NoError(t, err)
		return priv, base64.RawURLEncoding.EncodeToString(tp)
	}
	deviceKey, jkt := newKey()
	thiefKey, thiefJKT := newKey()

	jti := 0
	proof := func(priv *mldsa.PrivateKey, code string) string {
		jti++
		sum := sha512.Sum512([]byte(code))
		payload, err := json.Marshal(map[string]interface{}{
			"jti":    fmt.Sprintf("e2e-%d", jti),
			"htm":    "POST",
			"htu":    publicTS.URL + "/oauth2/token",
			"iat":    time.Now().UTC().Unix(),
			"c_s512": base64.RawURLEncoding.EncodeToString(sum[:]),
		})
		require.NoError(t, err)
		signer, err := jose.NewSigner(
			jose.SigningKey{Algorithm: jose.MLDSA87, Key: priv},
			(&jose.SignerOptions{}).WithType("dpop+jwt").
				WithHeader("jwk", jose.JSONWebKey{Key: priv.PublicKey(), Algorithm: string(jose.MLDSA87), Use: "sig"}),
		)
		require.NoError(t, err)
		obj, err := signer.Sign(payload)
		require.NoError(t, err)
		compact, err := obj.CompactSerialize()
		require.NoError(t, err)
		return compact
	}

	const verifier = "dpop-test-verifier-0123456789-abcdefghijklmnop"
	challengeSum := sha512.Sum512([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeSum[:])

	// authorize runs the browser flow and returns the final redirect query
	// (code or error). extra is appended to the query verbatim, so tests
	// can send duplicate parameters.
	authorize := func(clientID, extra string) url.Values {
		q := url.Values{
			"client_id":             {clientID},
			"response_type":         {"code"},
			"scope":                 {"hydra offline openid"},
			"redirect_uri":          {callbackURL},
			"state":                 {"state-0123456789"},
			"nonce":                 {"nonce-0123456789"},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S512"},
		}
		u := publicTS.URL + "/oauth2/auth?" + q.Encode() + extra
		res, err := testhelpers.NewEmptyJarClient(t).Get(u)
		require.NoError(t, err)
		defer res.Body.Close() //nolint:errcheck
		_, _ = io.Copy(io.Discard, res.Body)
		return res.Request.URL.Query()
	}

	exchange := func(clientID, code, codeVerifier, dpopProof string, extra url.Values) (int, gjson.Result) {
		form := url.Values{
			"grant_type":   {"authorization_code"},
			"code":         {code},
			"client_id":    {clientID},
			"redirect_uri": {callbackURL},
		}
		if codeVerifier != "" {
			form.Set("code_verifier", codeVerifier)
		}
		for k, vs := range extra {
			form[k] = vs
		}
		req, err := http.NewRequest(http.MethodPost, publicTS.URL+"/oauth2/token",
			strings.NewReader(form.Encode()))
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

	// Discovery advertises ML-DSA-87 on both well-known paths, whether or not
	// any client is required to bind, because opt-in binding is honored.
	for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
		res, err := publicTS.Client().Get(publicTS.URL + path)
		require.NoError(t, err)
		body, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		require.NoError(t, res.Body.Close())
		require.Equal(t, http.StatusOK, res.StatusCode, string(body))
		algs := gjson.GetBytes(body, "dpop_signing_alg_values_supported").Array()
		require.Len(t, algs, 1, string(body))
		assert.Equal(t, "ML-DSA-87", algs[0].Str)
	}

	// The required client cannot get an unbound, malformed or duplicate
	// binding, and fails before login is even requested.
	loginCalls := len(loginRequestURLs)
	for _, extra := range []string{"", "&dpop_jkt=not-a-thumbprint", "&dpop_jkt=" + jkt + "&dpop_jkt=" + jkt} {
		q := authorize("klawu-cli", extra)
		assert.Empty(t, q.Get("code"), q.Encode())
		assert.Equal(t, "invalid_request", q.Get("error"), q.Encode())
	}
	assert.Equal(t, loginCalls, len(loginRequestURLs), "invalid dpop_jkt must fail before login")

	// PKCE is still enforced at authorize time for the public required
	// client, binding or not: no code_challenge, no code.
	noPKCE := url.Values{
		"client_id":       {"klawu-cli"},
		"response_type":   {"code"},
		"scope":           {"hydra offline openid"},
		"redirect_uri":    {callbackURL},
		"state":           {"state-0123456789"},
		"nonce":           {"nonce-0123456789"},
		"dpop_jkt":        {jkt},
		"dpop_jkt_method": {"S512"},
	}
	res, err := testhelpers.NewEmptyJarClient(t).Get(publicTS.URL + "/oauth2/auth?" + noPKCE.Encode())
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, res.Body)
	require.NoError(t, res.Body.Close())
	q := res.Request.URL.Query()
	assert.Empty(t, q.Get("code"), q.Encode())
	assert.Equal(t, "invalid_request", q.Get("error"), q.Encode())

	// Bound issuance through login and consent.
	q = authorize("klawu-cli", "&dpop_jkt="+jkt+"&dpop_jkt_method=S512")
	code := q.Get("code")
	require.NotEmpty(t, code, q.Encode())
	require.NotEmpty(t, loginRequestURLs)
	assert.Contains(t, loginRequestURLs[len(loginRequestURLs)-1], "dpop_jkt="+jkt,
		"dpop_jkt must survive into the login request URL")
	require.NotEmpty(t, consentRequestURLs)
	assert.Contains(t, consentRequestURLs[len(consentRequestURLs)-1], "dpop_jkt="+jkt,
		"dpop_jkt must survive into the consent request URL")

	// Unknown code and wrong key are indistinguishable.
	_, unknownBody := exchange("klawu-cli", "unknown-code-value", verifier, "", nil)
	assert.Equal(t, "invalid_grant", unknownBody.Get("error").Str)

	// The thief has the code and the PKCE verifier but not the key.
	status, body := exchange("klawu-cli", code, verifier, "", nil)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_dpop_proof", body.Get("error").Str, body.Raw)

	status, body = exchange("klawu-cli", code, verifier, proof(thiefKey, code), nil)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", body.Get("error").Str, body.Raw)
	assert.Equal(t, unknownBody.Get("error_description").Str, body.Get("error_description").Str,
		"wrong key must be identical to unknown code")
	assert.Equal(t, unknownBody.Get("error_hint").Str, body.Get("error_hint").Str)

	// A proof bound to a different code is invalid_dpop_proof.
	status, body = exchange("klawu-cli", code, verifier, proof(deviceKey, "some-other-code"), nil)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_dpop_proof", body.Get("error").Str, body.Raw)

	// None of the failed proofs consumed the code or the PKCE session:
	// the bound key with the verifier still redeems it.
	goodProof := proof(deviceKey, code)
	status, body = exchange("klawu-cli", code, verifier, goodProof, nil)
	require.Equal(t, http.StatusOK, status, body.Raw)
	assert.Equal(t, "DPoP", body.Get("token_type").Str)
	accessToken := body.Get("access_token").Str
	refreshToken := body.Get("refresh_token").Str
	require.NotEmpty(t, accessToken)
	require.NotEmpty(t, refreshToken)

	introspected := testhelpers.IntrospectToken(t, accessToken, adminTS)
	require.True(t, introspected.Get("active").Bool(), introspected.Raw)
	assertIntrospectionCnfJKT(t, introspected, jkt)
	assert.Equal(t, "DPoP", introspected.Get("token_type").Str)

	// Replaying the exact proof is a replay, even against the used code.
	status, body = exchange("klawu-cli", code, verifier, goodProof, nil)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_dpop_proof", body.Get("error").Str, body.Raw)

	// Replaying the used code without the key must not revoke the tokens.
	status, body = exchange("klawu-cli", code, verifier, proof(thiefKey, code), nil)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", body.Get("error").Str, body.Raw)
	introspected = testhelpers.IntrospectToken(t, accessToken, adminTS)
	assert.True(t, introspected.Get("active").Bool(), introspected.Raw)

	// Refresh retains the binding and ignores a client-supplied dpop_jkt.
	req, err := http.NewRequest(http.MethodPost, publicTS.URL+"/oauth2/token",
		strings.NewReader(url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {refreshToken},
			"client_id":     {"klawu-cli"},
			"dpop_jkt":      {thiefJKT},
		}.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err = publicTS.Client().Do(req)
	require.NoError(t, err)
	refreshBody, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())
	require.Equal(t, http.StatusOK, res.StatusCode, string(refreshBody))
	assert.Equal(t, "DPoP", gjson.GetBytes(refreshBody, "token_type").Str)
	refreshed := testhelpers.IntrospectToken(t, gjson.GetBytes(refreshBody, "access_token").Str, adminTS)
	require.True(t, refreshed.Get("active").Bool(), refreshed.Raw)
	assertIntrospectionCnfJKT(t, refreshed, jkt)
	assert.Equal(t, "DPoP", refreshed.Get("token_type").Str)

	// PKCE is still required at redemption: a valid proof without the
	// verifier does not redeem a bound code.
	q = authorize("klawu-cli", "&dpop_jkt="+jkt+"&dpop_jkt_method=S512")
	pkceCode := q.Get("code")
	require.NotEmpty(t, pkceCode, q.Encode())
	status, body = exchange("klawu-cli", pkceCode, "", proof(deviceKey, pkceCode), nil)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", body.Get("error").Str, body.Raw)

	// Opt-in: a client that is not required to bind is bound when it
	// sends dpop_jkt.
	q = authorize("other-app", "&dpop_jkt="+jkt+"&dpop_jkt_method=S512")
	optInCode := q.Get("code")
	require.NotEmpty(t, optInCode, q.Encode())
	status, body = exchange("other-app", optInCode, verifier, "", nil)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_dpop_proof", body.Get("error").Str, body.Raw)
	status, body = exchange("other-app", optInCode, verifier, proof(deviceKey, optInCode), nil)
	require.Equal(t, http.StatusOK, status, body.Raw)
	assert.Equal(t, "DPoP", body.Get("token_type").Str)
	introspected = testhelpers.IntrospectToken(t, body.Get("access_token").Str, adminTS)
	assertIntrospectionCnfJKT(t, introspected, jkt)
	assert.Equal(t, "DPoP", introspected.Get("token_type").Str)

	// Unbound: a client that is not required and does not opt in redeems
	// as before, and a dpop_jkt invented at token time creates no binding.
	q = authorize("other-app", "")
	unboundCode := q.Get("code")
	require.NotEmpty(t, unboundCode, q.Encode())
	status, body = exchange("other-app", unboundCode, verifier, "",
		url.Values{"dpop_jkt": {thiefJKT}})
	require.Equal(t, http.StatusOK, status, body.Raw)
	assert.Equal(t, "bearer", body.Get("token_type").Str)
	introspected = testhelpers.IntrospectToken(t, body.Get("access_token").Str, adminTS)
	require.True(t, introspected.Get("active").Bool(), introspected.Raw)
	assert.False(t, introspected.Get("cnf").Exists(), introspected.Raw)
	assert.Equal(t, "Bearer", introspected.Get("token_type").Str)

	// Only a replay proven with the bound key triggers the existing
	// code-reuse revocation.
	status, body = exchange("klawu-cli", code, verifier, proof(deviceKey, code), nil)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", body.Get("error").Str, body.Raw)
	introspected = testhelpers.IntrospectToken(t, gjson.GetBytes(refreshBody, "access_token").Str, adminTS)
	assert.False(t, introspected.Get("active").Bool(), introspected.Raw)

}
