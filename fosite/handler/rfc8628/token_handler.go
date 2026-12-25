// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package rfc8628

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/pkg/errors"

	"github.com/ory/hydra/v2/fosite/handler/dpop"
	"github.com/ory/hydra/v2/fosite/handler/oauth2"
	"github.com/ory/x/errorsx"

	"github.com/ory/hydra/v2/fosite"
)

var _ fosite.TokenEndpointHandler = (*DeviceCodeTokenEndpointHandler)(nil)

// DeviceCodeTokenEndpointHandler is a token response handler for
// - the Authorize code grant using the explicit grant type as defined in https://tools.ietf.org/html/rfc6749#section-4.1
// - the Device Authorization Grant as defined in https://www.rfc-editor.org/rfc/rfc8628
type DeviceCodeTokenEndpointHandler struct {
	Storage interface {
		fosite.Transactional
		DeviceAuthStorageProvider
		oauth2.AccessTokenStorageProvider
		oauth2.RefreshTokenStorageProvider
		oauth2.TokenRevocationStorageProvider
	}
	Strategy interface {
		DeviceRateLimitStrategyProvider
		DeviceCodeStrategyProvider
		UserCodeStrategyProvider
		oauth2.AccessTokenStrategyProvider
		oauth2.RefreshTokenStrategyProvider
	}
	Config interface {
		fosite.AccessTokenLifespanProvider
		fosite.RefreshTokenLifespanProvider
		fosite.RefreshTokenScopesProvider
	}
}

func (c *DeviceCodeTokenEndpointHandler) CanSkipClientAuth(ctx context.Context, requester fosite.AccessRequester) bool {
	return false
}

func (c *DeviceCodeTokenEndpointHandler) CanHandleTokenEndpointRequest(ctx context.Context, requester fosite.AccessRequester) bool {
	return requester.GetGrantTypes().ExactOne(string(fosite.GrantTypeDeviceCode))
}

func (v DeviceCodeTokenEndpointHandler) CanHandleRequest(requester fosite.AccessRequester) bool {
	return requester.GetGrantTypes().ExactOne(string(fosite.GrantTypeDeviceCode))
}

func (c *DeviceCodeTokenEndpointHandler) PopulateTokenEndpointResponse(ctx context.Context, requester fosite.AccessRequester, responder fosite.AccessResponder) error {
	if !c.CanHandleTokenEndpointRequest(ctx, requester) {
		return errorsx.WithStack(fosite.ErrUnknownRequest)
	}

	code, signature, err := c.deviceCode(ctx, requester)
	if err != nil {
		return err
	}

	// The DPoP proof for this poll was already verified and its jti consumed
	// in HandleTokenEndpointRequest, which always runs before this in the
	// token endpoint flow; verifying again here would reject the same proof
	// as a replay. This reload only re-checks the code state and expiry.
	ar, err := c.session(ctx, requester, signature)
	if err != nil {
		return errorsx.WithStack(fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	if err := c.Strategy.DeviceCodeStrategy().ValidateDeviceCode(ctx, ar, code); err != nil {
		return errorsx.WithStack(err)
	}

	// Persist the DPoP binding with the issued tokens: in the stored form
	// (authoritative for introspection and refresh) and as cnf jkt#S512 in the
	// session extra claims. Re-asserting it here, after any token hook ran,
	// keeps a hook from silently dropping the binding.
	jkt := ar.GetRequestForm().Get(fosite.DPoPJKTFormParameter)
	if jkt == "" {
		// Opt-in binding verified in HandleTokenEndpointRequest; a
		// client-supplied dpop_jkt without a proof never reaches here
		// because BindOnProofIfPresented overwrites it from the proof.
		jkt = requester.GetRequestForm().Get(fosite.DPoPJKTFormParameter)
	}
	if jkt != "" {
		requester.GetRequestForm().Set(fosite.DPoPJKTFormParameter, jkt)
		fosite.SetDPoPConfirmation(requester.GetSession(), jkt)
	} else {
		requester.GetRequestForm().Del(fosite.DPoPJKTFormParameter)
	}

	for _, scope := range ar.GetGrantedScopes() {
		requester.GrantScope(scope)
	}

	for _, audience := range ar.GetGrantedAudience() {
		requester.GrantAudience(audience)
	}

	accessToken, accessTokenSignature, err := c.Strategy.AccessTokenStrategy().GenerateAccessToken(ctx, requester)
	if err != nil {
		return errors.WithStack(fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	var refreshToken, refreshTokenSignature string
	if c.canIssueRefreshToken(ctx, requester) {
		refreshToken, refreshTokenSignature, err = c.Strategy.RefreshTokenStrategy().GenerateRefreshToken(ctx, requester)
		if err != nil {
			return errors.WithStack(fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
		}
	}

	err = c.Storage.Transaction(ctx, func(ctx context.Context) error {
		// Single-use gate: if a concurrent redemption already consumed
		// the code, this fails and no second token set is issued.
		if err := c.Storage.DeviceAuthStorage().InvalidateDeviceCodeSession(ctx, signature); err != nil {
			return err
		}
		if err := c.Storage.AccessTokenStorage().CreateAccessTokenSession(ctx, accessTokenSignature, requester.Sanitize([]string{fosite.DPoPJKTFormParameter})); err != nil {
			return err
		}
		if refreshTokenSignature != "" {
			if err := c.Storage.RefreshTokenStorage().CreateRefreshTokenSession(ctx, refreshTokenSignature, accessTokenSignature, requester.Sanitize([]string{fosite.DPoPJKTFormParameter})); err != nil {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, fosite.ErrInvalidatedDeviceCode) {
		// Lost a concurrent redemption race, or the code was already
		// consumed: the code is single-use, this is not a server error.
		return errorsx.WithStack(fosite.ErrInvalidGrant.WithHint("The device code has already been used."))
	} else if err != nil {
		return errors.WithStack(fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	lifeSpan := fosite.GetEffectiveLifespan(requester.GetClient(), c.getGrantType(requester), fosite.AccessToken, c.Config.GetAccessTokenLifespan(ctx))
	responder.SetAccessToken(accessToken)
	// Bound tokens are labeled "DPoP" (RFC 9449 section 5); unbound
	// tokens keep "bearer". See the profile note in handler/dpop.
	responder.SetTokenType(fosite.AccessTokenType(requester))
	responder.SetExpiresIn(getExpiresIn(requester, fosite.AccessToken, lifeSpan, time.Now().UTC()))
	responder.SetScopes(requester.GetGrantedScopes())
	if refreshToken != "" {
		responder.SetExtra("refresh_token", refreshToken)
	}

	return nil
}

func (c *DeviceCodeTokenEndpointHandler) HandleTokenEndpointRequest(ctx context.Context, requester fosite.AccessRequester) error {
	if !c.CanHandleTokenEndpointRequest(ctx, requester) {
		return errorsx.WithStack(errorsx.WithStack(fosite.ErrUnknownRequest))
	}

	var err error
	if err = c.validateGrantTypes(requester); err != nil {
		return err
	}

	var code, signature string
	if code, signature, err = c.deviceCode(ctx, requester); err != nil {
		return err
	}

	if err = c.validateCode(ctx, requester, code); err != nil {
		return errorsx.WithStack(err)
	}

	ar, invalidated, err := c.loadSession(ctx, requester, signature)
	if err != nil {
		return err
	}

	// For a DPoP-bound code, verify the proof before disclosing anything
	// about the code: not pending, denied or expired, and not even that it
	// was already used. A wrong key gets the same generic invalid_grant as
	// an unknown code, and the grant survives for the right key.
	if err = c.verifyBinding(ctx, requester, ar, code); err != nil {
		return err
	}

	if invalidated {
		// Reuse of a consumed device code revokes the tokens issued from
		// it, but only the client the code was issued to can trigger the
		// revocation; any other client gets the same generic error as an
		// unknown code.
		if ar.GetClient().GetID() != requester.GetClient().GetID() {
			return errorsx.WithStack(fosite.ErrInvalidGrant)
		}
		return c.revokeTokens(ctx, ar.GetID())
	}

	// Only a verified poll learns the authorization state.
	if err = checkUserCodeState(ar); err != nil {
		return err
	}

	if err = c.Strategy.DeviceCodeStrategy().ValidateDeviceCode(ctx, ar, code); err != nil {
		return errorsx.WithStack(err)
	}

	// Override scopes
	requester.SetRequestedScopes(ar.GetRequestedScopes())

	// Override audiences
	requester.SetRequestedAudience(ar.GetRequestedAudience())

	// The authorization server MUST ensure that
	// the authorization code was issued to the authenticated confidential client,
	// or if the client is public, ensure that the code was issued to "client_id" in the request
	if ar.GetClient().GetID() != requester.GetClient().GetID() {
		return errorsx.WithStack(fosite.ErrInvalidGrant.WithHint("The OAuth 2.0 Client ID from this request does not match the one from the authorize request."))
	}

	// Checking of POST client_id skipped, because
	// if the client type is confidential or the client was issued client credentials (or assigned other authentication requirements),
	// the client MUST authenticate with the authorization server as described in Section 3.2.1.
	requester.SetSession(ar.GetSession())
	requester.SetID(ar.GetID())
	if jkt := ar.GetRequestForm().Get(fosite.DPoPJKTFormParameter); jkt != "" {
		// Overwrite any client-supplied value with the stored binding.
		requester.GetRequestForm().Set(fosite.DPoPJKTFormParameter, jkt)
		fosite.SetDPoPConfirmation(requester.GetSession(), jkt)
	} else {
		requester.GetRequestForm().Del(fosite.DPoPJKTFormParameter)
	}

	atLifespan := fosite.GetEffectiveLifespan(requester.GetClient(), c.getGrantType(requester), fosite.AccessToken, c.Config.GetAccessTokenLifespan(ctx))
	requester.GetSession().SetExpiresAt(fosite.AccessToken, time.Now().UTC().Add(atLifespan).Round(time.Second))

	rtLifespan := fosite.GetEffectiveLifespan(requester.GetClient(), c.getGrantType(requester), fosite.RefreshToken, c.Config.GetRefreshTokenLifespan(ctx))
	if rtLifespan > -1 {
		requester.GetSession().SetExpiresAt(fosite.RefreshToken, time.Now().UTC().Add(rtLifespan).Round(time.Second))
	}

	return nil
}

func (c *DeviceCodeTokenEndpointHandler) canIssueRefreshToken(ctx context.Context, requester fosite.Requester) bool {
	scopes := c.Config.GetRefreshTokenScopes(ctx)

	// Require one of the refresh token scopes, if set.
	if len(scopes) > 0 && !requester.GetGrantedScopes().HasOneOf(scopes...) {
		return false
	}

	// Do not issue a refresh token to clients that cannot use the refresh token grant type.
	if !requester.GetClient().GetGrantTypes().Has("refresh_token") {
		return false
	}

	return true
}

func (c *DeviceCodeTokenEndpointHandler) revokeTokens(ctx context.Context, reqId string) error {
	hint := "The authorization code has already been used."
	var debug strings.Builder

	revokeAndAppendErr := func(tokenType string, revokeFunc func(context.Context, string) error) {
		if err := revokeFunc(ctx, reqId); err != nil {
			hint += fmt.Sprintf(" Additionally, an error occurred during processing the %s token revocation.", tokenType)
			debug.WriteString(fmt.Sprintf("Revocation of %s token lead to error %s.", tokenType, err.Error()))
		}
	}

	revokeAndAppendErr("access", c.Storage.TokenRevocationStorage().RevokeAccessToken)
	revokeAndAppendErr("refresh", c.Storage.TokenRevocationStorage().RevokeRefreshToken)

	return errorsx.WithStack(fosite.ErrInvalidGrant.WithHint(hint).WithDebug(debug.String()))
}

func (c DeviceCodeTokenEndpointHandler) deviceCode(ctx context.Context, requester fosite.AccessRequester) (code string, signature string, err error) {
	code = requester.GetRequestForm().Get("device_code")

	signature, err = c.Strategy.DeviceCodeStrategy().DeviceCodeSignature(ctx, code)
	if err != nil {
		return "", "", errorsx.WithStack(fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	return
}

func (c DeviceCodeTokenEndpointHandler) validateCode(ctx context.Context, requester fosite.Requester, code string) error {
	shouldRateLimit, err := c.Strategy.DeviceRateLimitStrategy().ShouldRateLimit(ctx, code)
	if err != nil {
		return err
	}
	if shouldRateLimit {
		return errorsx.WithStack(fosite.ErrSlowDown)
	}
	return nil
}

// loadSession loads the device request without disclosing its state.
// An unknown code is a generic invalid_grant with no hint or debug, byte
// identical to the wrong-DPoP-key error, so polling is not an oracle for
// code existence. An invalidated (already used) code is reported through
// the invalidated return value, after the caller has verified any DPoP
// binding, so replaying a used bound code without the key cannot trigger
// token revocation.
func (s DeviceCodeTokenEndpointHandler) loadSession(ctx context.Context, requester fosite.AccessRequester, codeSignature string) (fosite.DeviceRequester, bool, error) {
	req, err := s.Storage.DeviceAuthStorage().GetDeviceCodeSession(ctx, codeSignature, requester.GetSession())

	if err != nil && errors.Is(err, fosite.ErrInvalidatedDeviceCode) {
		if req != nil {
			return req, true, nil
		}

		return req, false, fosite.ErrServerError.
			WithHint("Misconfigured code lead to an error that prohibited the OAuth 2.0 Framework from processing this request.").
			WithDebug("\"GetDeviceCodeSession\" must return a value for \"fosite.Requester\" when returning \"ErrInvalidatedDeviceCode\".")
	}

	if err != nil && errors.Is(err, fosite.ErrNotFound) {
		// The cause is for server-side logs only; it is not rendered.
		return nil, false, errorsx.WithStack(fosite.ErrInvalidGrant.WithWrap(err))
	}

	if err != nil {
		return nil, false, errorsx.WithStack(fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	return req, false, nil
}

// session loads the device request and checks its state. It is used by
// PopulateTokenEndpointResponse, where the poll has already been verified.
func (s DeviceCodeTokenEndpointHandler) session(ctx context.Context, requester fosite.AccessRequester, codeSignature string) (fosite.DeviceRequester, error) {
	req, invalidated, err := s.loadSession(ctx, requester, codeSignature)
	if err != nil {
		return nil, err
	}
	if invalidated {
		return req, fosite.ErrInvalidatedDeviceCode
	}
	if err := checkUserCodeState(req); err != nil {
		return nil, err
	}
	return req, nil
}

func checkUserCodeState(req fosite.DeviceRequester) error {
	switch req.GetUserCodeState() {
	case fosite.UserCodeUnused:
		return fosite.ErrAuthorizationPending
	case fosite.UserCodeRejected:
		return fosite.ErrAccessDenied
	}
	return nil
}

// verifyBinding requires a valid DPoP proof for every poll of a bound
// device code, consuming the proof jti even when the poll then returns
// authorization_pending. Unbound codes poll as before. The raw request is
// read from the context, where the token endpoint handler puts it.
func (c DeviceCodeTokenEndpointHandler) verifyBinding(ctx context.Context, requester fosite.AccessRequester, ar fosite.DeviceRequester, code string) error {
	if jkt := ar.GetRequestForm().Get(fosite.DPoPJKTFormParameter); jkt != "" {
		return dpop.VerifyBoundCode(ctx, c.Storage, c.Config, ar.GetClient().GetID(), jkt, code)
	}
	return dpop.BindOnProofIfPresented(ctx, c.Storage, c.Config, requester, code)
}

func (v DeviceCodeTokenEndpointHandler) validateGrantTypes(requester fosite.AccessRequester) error {
	if !requester.GetClient().GetGrantTypes().Has(string(fosite.GrantTypeDeviceCode)) {
		return errorsx.WithStack(fosite.ErrUnauthorizedClient.WithHint("The OAuth 2.0 Client is not allowed to use authorization grant \"urn:ietf:params:oauth:grant-type:device_code\"."))
	}

	return nil
}

func (v DeviceCodeTokenEndpointHandler) getGrantType(requester fosite.AccessRequester) fosite.GrantType {
	return fosite.GrantTypeDeviceCode
}

func getExpiresIn(r fosite.Requester, key fosite.TokenType, defaultLifespan time.Duration, now time.Time) time.Duration {
	if r.GetSession().GetExpiresAt(key).IsZero() {
		return defaultLifespan
	}
	return time.Duration(r.GetSession().GetExpiresAt(key).UnixNano() - now.UnixNano())
}
