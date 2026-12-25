// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"time"

	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/hydra/v2/fosite/handler/dpop"
	"github.com/ory/x/errorsx"

	"github.com/pkg/errors"
)

// HandleTokenEndpointRequest implements
// * https://tools.ietf.org/html/rfc6749#section-4.1.3 (everything)
func (c *AuthorizeExplicitGrantHandler) HandleTokenEndpointRequest(ctx context.Context, request fosite.AccessRequester) error {
	if !c.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(errorsx.WithStack(fosite.ErrUnknownRequest))
	}

	if !request.GetClient().GetGrantTypes().Has("authorization_code") {
		return errorsx.WithStack(fosite.ErrUnauthorizedClient.WithHint("The OAuth 2.0 Client is not allowed to use authorization grant \"authorization_code\"."))
	}

	code := request.GetRequestForm().Get("code")
	signature := c.Strategy.AuthorizeCodeStrategy().AuthorizeCodeSignature(ctx, code)
	authorizeRequest, err := c.Storage.AuthorizeCodeStorage().GetAuthorizeCodeSession(ctx, code, signature, request.GetSession())
	if errors.Is(err, fosite.ErrInvalidatedAuthorizeCode) {
		if authorizeRequest == nil {
			return fosite.ErrServerError.
				WithHint("Misconfigured code lead to an error that prohibited the OAuth 2.0 Framework from processing this request.").
				WithDebug("GetAuthorizeCodeSession must return a value for \"fosite.Requester\" when returning \"ErrInvalidatedAuthorizeCode\".")
		}

		// For a DPoP-bound code, verify the proof before disclosing that
		// the code was already used and before revoking anything: a
		// replay without the bound key gets the generic invalid_grant
		// and must not revoke the tokens the legitimate redemption
		// issued (mirrors the device flow hardening).
		if err := c.verifyBinding(ctx, request, authorizeRequest, code); err != nil {
			return err
		}

		// If an authorize code is used twice, we revoke all refresh and access tokens associated with this request.
		reqID := authorizeRequest.GetID()
		hint := "The authorization code has already been used."
		debug := ""
		if revErr := c.Storage.TokenRevocationStorage().RevokeAccessToken(ctx, reqID); revErr != nil {
			hint += " Additionally, an error occurred during processing the access token revocation."
			debug += "Revocation of access_token lead to error " + revErr.Error() + "."
		}
		if revErr := c.Storage.TokenRevocationStorage().RevokeRefreshToken(ctx, reqID); revErr != nil {
			hint += " Additionally, an error occurred during processing the refresh token revocation."
			debug += "Revocation of refresh_token lead to error " + revErr.Error() + "."
		}
		return errorsx.WithStack(fosite.ErrInvalidGrant.WithHint(hint).WithDebug(debug))
	} else if err != nil && errors.Is(err, fosite.ErrNotFound) {
		// Generic invalid_grant with no hint or debug, byte identical to
		// the wrong-DPoP-key error, so the token endpoint is not an
		// oracle for code existence. The cause is for server-side logs
		// only; it is not rendered.
		return errorsx.WithStack(fosite.ErrInvalidGrant.WithWrap(err))
	} else if err != nil {
		return errorsx.WithStack(fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	// For a DPoP-bound code, verify the proof before disclosing anything
	// about the code (expiry, client or redirect mismatch) and before
	// anything that consumes it. This handler runs before the PKCE
	// handler, which deletes the PKCE session, and the code itself is
	// only invalidated in PopulateTokenEndpointResponse, so a missing,
	// malformed, replayed or wrong-key proof leaves both the code and
	// the PKCE session intact for a retry with a fresh proof. PKCE is
	// still enforced afterwards by the PKCE handler.
	if err := c.verifyBinding(ctx, request, authorizeRequest, code); err != nil {
		return err
	}

	// The authorization server MUST verify that the authorization code is valid
	// This needs to happen after store retrieval for the session to be hydrated properly
	if err := c.Strategy.AuthorizeCodeStrategy().ValidateAuthorizeCode(ctx, request, code); err != nil {
		return errorsx.WithStack(fosite.ErrInvalidGrant.WithWrap(err).WithDebug(err.Error()))
	}

	// Override scopes
	request.SetRequestedScopes(authorizeRequest.GetRequestedScopes())

	// Override audiences
	request.SetRequestedAudience(authorizeRequest.GetRequestedAudience())

	// The authorization server MUST ensure that
	// the authorization code was issued to the authenticated confidential client,
	// or if the client is public, ensure that the code was issued to "client_id" in the request,
	if authorizeRequest.GetClient().GetID() != request.GetClient().GetID() {
		return errorsx.WithStack(fosite.ErrInvalidGrant.WithHint("The OAuth 2.0 Client ID from this request does not match the one from the authorize request."))
	}

	// ensure that the "redirect_uri" parameter is present if the
	// "redirect_uri" parameter was included in the initial authorization
	// request as described in Section 4.1.1, and if included ensure that
	// their values are identical.
	forcedRedirectURI := authorizeRequest.GetRequestForm().Get("redirect_uri")
	if forcedRedirectURI != "" && forcedRedirectURI != request.GetRequestForm().Get("redirect_uri") {
		return errorsx.WithStack(fosite.ErrInvalidGrant.WithHint("The \"redirect_uri\" from this request does not match the one from the authorize request."))
	}

	// Checking of POST client_id skipped, because
	// if the client type is confidential or the client was issued client
	// credentials (or assigned other authentication requirements),
	// the client MUST authenticate with the authorization server as described
	// in Section 3.2.1.
	request.SetSession(authorizeRequest.GetSession())
	request.SetID(authorizeRequest.GetID())

	// Persist the DPoP binding with the issued tokens: overwrite any
	// client-supplied dpop_jkt with the stored binding (or drop it for
	// an unbound code, so a token request cannot invent a binding), and
	// record cnf jkt#S512 in the session extra claims.
	if jkt := authorizeRequest.GetRequestForm().Get(fosite.DPoPJKTFormParameter); jkt != "" {
		request.GetRequestForm().Set(fosite.DPoPJKTFormParameter, jkt)
		fosite.SetDPoPConfirmation(request.GetSession(), jkt)
	} else if jkt := request.GetRequestForm().Get(fosite.DPoPJKTFormParameter); jkt != "" {
		// Opt-in binding from a proof presented at redemption,
		// verified in verifyBinding above.
		fosite.SetDPoPConfirmation(request.GetSession(), jkt)
	}

	atLifespan := fosite.GetEffectiveLifespan(request.GetClient(), fosite.GrantTypeAuthorizationCode, fosite.AccessToken, c.Config.GetAccessTokenLifespan(ctx))
	request.GetSession().SetExpiresAt(fosite.AccessToken, time.Now().UTC().Add(atLifespan).Round(time.Second))

	rtLifespan := fosite.GetEffectiveLifespan(request.GetClient(), fosite.GrantTypeAuthorizationCode, fosite.RefreshToken, c.Config.GetRefreshTokenLifespan(ctx))
	if rtLifespan > -1 {
		request.GetSession().SetExpiresAt(fosite.RefreshToken, time.Now().UTC().Add(rtLifespan).Round(time.Second))
	}

	return nil
}

// verifyBinding requires a valid DPoP proof for redeeming a bound
// authorization code. Unbound codes redeem as before. The raw request is
// read from the context, where the token endpoint handler puts it.
func (c *AuthorizeExplicitGrantHandler) verifyBinding(ctx context.Context, request fosite.AccessRequester, authorizeRequest fosite.Requester, code string) error {
	if jkt := authorizeRequest.GetRequestForm().Get(fosite.DPoPJKTFormParameter); jkt != "" {
		return dpop.VerifyBoundCode(ctx, c.Storage, c.Config, authorizeRequest.GetClient().GetID(), jkt, code)
	}
	// Unbound code: a presented proof binds the issued tokens
	// (opt-in), it is never silently ignored for bearer tokens.
	return dpop.BindOnProofIfPresented(ctx, c.Storage, c.Config, request, code)
}

func canIssueRefreshToken(ctx context.Context, c *AuthorizeExplicitGrantHandler, request fosite.Requester) bool {
	scope := c.Config.GetRefreshTokenScopes(ctx)
	// Require one of the refresh token scopes, if set.
	if len(scope) > 0 && !request.GetGrantedScopes().HasOneOf(scope...) {
		return false
	}
	// Do not issue a refresh token to clients that cannot use the refresh token grant type.
	if !request.GetClient().GetGrantTypes().Has("refresh_token") {
		return false
	}
	return true
}

func (c *AuthorizeExplicitGrantHandler) PopulateTokenEndpointResponse(ctx context.Context, requester fosite.AccessRequester, responder fosite.AccessResponder) (err error) {
	if !c.CanHandleTokenEndpointRequest(ctx, requester) {
		return errorsx.WithStack(fosite.ErrUnknownRequest)
	}

	code := requester.GetRequestForm().Get("code")
	signature := c.Strategy.AuthorizeCodeStrategy().AuthorizeCodeSignature(ctx, code)
	authorizeRequest, err := c.Storage.AuthorizeCodeStorage().GetAuthorizeCodeSession(ctx, code, signature, requester.GetSession())
	if err != nil {
		return errorsx.WithStack(fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	} else if err := c.Strategy.AuthorizeCodeStrategy().ValidateAuthorizeCode(ctx, requester, code); err != nil {
		// This needs to happen after store retrieval for the session to be hydrated properly
		return errorsx.WithStack(fosite.ErrInvalidRequest.WithWrap(err).WithDebug(err.Error()))
	}

	// The DPoP proof was already verified and its jti consumed in
	// HandleTokenEndpointRequest, which always runs before this in the
	// token endpoint flow; verifying again here would reject the same
	// proof as a replay. This reload only re-checks the code state and
	// re-asserts the binding after any token hook ran, so a hook cannot
	// silently drop it from the issued tokens.
	jkt := authorizeRequest.GetRequestForm().Get(fosite.DPoPJKTFormParameter)
	if jkt == "" {
		// Opt-in binding verified in HandleTokenEndpointRequest.
		jkt = requester.GetRequestForm().Get(fosite.DPoPJKTFormParameter)
	}
	if jkt != "" {
		requester.GetRequestForm().Set(fosite.DPoPJKTFormParameter, jkt)
		fosite.SetDPoPConfirmation(requester.GetSession(), jkt)
	} else {
		requester.GetRequestForm().Del(fosite.DPoPJKTFormParameter)
	}

	for _, scope := range authorizeRequest.GetGrantedScopes() {
		requester.GrantScope(scope)
	}

	for _, audience := range authorizeRequest.GetGrantedAudience() {
		requester.GrantAudience(audience)
	}

	access, accessSignature, err := c.Strategy.AccessTokenStrategy().GenerateAccessToken(ctx, requester)
	if err != nil {
		return errorsx.WithStack(fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	var refresh, refreshSignature string
	if canIssueRefreshToken(ctx, c, authorizeRequest) {
		refresh, refreshSignature, err = c.Strategy.RefreshTokenStrategy().GenerateRefreshToken(ctx, requester)
		if err != nil {
			return errorsx.WithStack(fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
		}
	}

	err = c.Storage.Transaction(ctx, func(ctx context.Context) error {
		if err := c.Storage.AuthorizeCodeStorage().InvalidateAuthorizeCodeSession(ctx, code, signature); err != nil {
			return err
		}
		if err := c.Storage.AccessTokenStorage().CreateAccessTokenSession(ctx, accessSignature, requester.Sanitize([]string{fosite.DPoPJKTFormParameter})); err != nil {
			return err
		}
		if refreshSignature != "" {
			if err := c.Storage.RefreshTokenStorage().CreateRefreshTokenSession(ctx, refreshSignature, accessSignature, requester.Sanitize([]string{fosite.DPoPJKTFormParameter})); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		// A storage call inside the transaction may return a deliberate
		// client-facing grant error (e.g. invalid_grant when a code was
		// already used). Preserve its status instead of masking it as a
		// server error, so a losing concurrent redemption returns 400
		// invalid_grant rather than 500.
		if errors.Is(err, fosite.ErrInvalidGrant) {
			return errorsx.WithStack(err)
		}
		return errors.WithStack(fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	responder.SetAccessToken(access)
	// Bound tokens are labeled "DPoP" (RFC 9449 section 5); unbound
	// tokens keep "bearer". See the profile note in handler/dpop.
	responder.SetTokenType(fosite.AccessTokenType(requester))
	atLifespan := fosite.GetEffectiveLifespan(requester.GetClient(), fosite.GrantTypeAuthorizationCode, fosite.AccessToken, c.Config.GetAccessTokenLifespan(ctx))
	responder.SetExpiresIn(getExpiresIn(requester, fosite.AccessToken, atLifespan, time.Now().UTC()))
	responder.SetScopes(requester.GetGrantedScopes())
	if refresh != "" {
		responder.SetExtra("refresh_token", refresh)
	}

	return nil
}

func (c *AuthorizeExplicitGrantHandler) CanSkipClientAuth(_ context.Context, _ fosite.AccessRequester) bool {
	return false
}

func (c *AuthorizeExplicitGrantHandler) CanHandleTokenEndpointRequest(_ context.Context, requester fosite.AccessRequester) bool {
	// grant_type REQUIRED.
	// Value MUST be set to "authorization_code"
	return requester.GetGrantTypes().ExactOne("authorization_code")
}
