// Copyright © 2022 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/hashicorp/go-retryablehttp"
	"github.com/pkg/errors"

	"github.com/ory/x/httpx"

	"github.com/ory/herodot"
	"github.com/ory/hydra/v2/driver/config"
	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/x/ipx"
)

var supportedAuthTokenSigningAlgs = []string{fosite.SigningAlgorithm}

func isSupportedAuthTokenSigningAlg(alg string) bool {
	return slices.Contains(supportedAuthTokenSigningAlgs, alg)
}

type validatorRegistry interface {
	httpx.ClientProvider
	config.Provider
}

type Validator struct {
	r validatorRegistry
}

func NewValidator(r validatorRegistry) *Validator {
	return &Validator{r: r}
}

func (v *Validator) Validate(ctx context.Context, c *Client) error {
	for _, gt := range c.GetGrantTypes() {
		if slices.Contains(v.r.Config().GrantTypesDisabled(ctx), gt) {
			return errors.WithStack(ErrInvalidClientMetadata.WithHintf("Grant type %q is disabled by configuration and cannot be registered.", gt))
		}
	}

	// Retired legacy CLI scopes must never be registered on any
	// client: the canonical scope set is the exact bundle list and
	// authorize would otherwise proceed with a dead grant.
	for _, scope := range c.GetScopes() {
		if strings.HasPrefix(scope, "com.klawu.cli.") {
			return errors.WithStack(ErrInvalidClientMetadata.WithHintf("Scope %q is retired and cannot be registered.", scope))
		}
	}

	if c.TokenEndpointAuthMethod == "" {
		c.TokenEndpointAuthMethod = "client_secret_basic"
	} else if c.TokenEndpointAuthMethod == "private_key_jwt" {
		if len(c.JSONWebKeysURI) == 0 && c.GetJSONWebKeys() == nil {
			return errors.WithStack(ErrInvalidClientMetadata.WithHint("When token_endpoint_auth_method is 'private_key_jwt', either jwks or jwks_uri must be set."))
		}
		if c.TokenEndpointAuthSigningAlgorithm != "" && !isSupportedAuthTokenSigningAlg(c.TokenEndpointAuthSigningAlgorithm) {
			return errors.WithStack(ErrInvalidClientMetadata.WithHint("Only ML-DSA-87 is supported as algorithm for private key authentication."))
		}
	}

	if len(c.JSONWebKeysURI) > 0 && c.GetJSONWebKeys() != nil {
		return errors.WithStack(ErrInvalidClientMetadata.WithHint("Fields jwks and jwks_uri can not both be set, you must choose one."))
	}

	if jsonWebKeys := c.GetJSONWebKeys(); jsonWebKeys != nil {
		for _, k := range jsonWebKeys.Keys {
			if !k.Valid() {
				return errors.WithStack(ErrInvalidClientMetadata.WithHint("Invalid JSON web key in set."))
			}
			if err := strictJWKCheck(k); err != nil {
				return errors.WithStack(err)
			}
		}
	}

	if v.r.Config().ClientHTTPNoPrivateIPRanges() {
		values := map[string]string{}
		if c.JSONWebKeysURI != "" {
			values["jwks_uri"] = c.JSONWebKeysURI
		}
		if c.BackChannelLogoutURI != "" {
			values["backchannel_logout_uri"] = c.BackChannelLogoutURI
		}
		if c.SectorIdentifierURI != "" {
			values["sector_identifier_uri"] = c.SectorIdentifierURI
		}

		for k, v := range c.RequestURIs {
			if v != "" {
				values[fmt.Sprintf("request_uris.%d", k)] = v
			}
		}

		if err := ipx.AreAllAssociatedIPsAllowed(ctx, values); err != nil {
			return errors.WithStack(ErrInvalidClientMetadata.WithHintf("Client IP address is not allowed: %s", err))
		}
	}

	// TODO: For clients that support dynamic registration, validate that each of these URIs are part of the redirect_uris, as per the spec.
	//    The authorization server SHOULD check to see if the "logo_uri", "tos_uri", "client_uri", and "policy_uri" have the same host and scheme as the those defined in the array of "redirect_uris" and that all of these URIs resolve to valid web pages.
	//    https://datatracker.ietf.org/doc/html/rfc7591#section-5

	// TODO: In addition, the logo_uri should be a valid image.
	//    The value of this field MUST point to a valid image file.

	for f, uri := range map[string]string{
		"tos_uri":    c.TermsOfServiceURI,
		"policy_uri": c.PolicyURI,
		"logo_uri":   c.LogoURI,
		"client_uri": c.ClientURI,
	} {
		if uri == "" {
			continue
		}
		u, err := url.ParseRequestURI(uri)
		if err != nil {
			return errors.WithStack(ErrInvalidClientMetadata.WithHintf("Field %s must be a valid URI.", f))
		}

		if u.Scheme != "https" && u.Scheme != "http" {
			return errors.WithStack(ErrInvalidClientMetadata.WithHintf("%s must use https:// or http:// as HTTP scheme for field %s.", uri, f))
		}
	}

	if len(c.Secret) > 0 && len(c.Secret) < 6 {
		return errors.WithStack(ErrInvalidClientMetadata.WithHint("Field client_secret must contain a secret that is at least 6 characters long."))
	}

	if len(c.Scope) == 0 {
		c.Scope = strings.Join(v.r.Config().DefaultClientScope(ctx), " ")
	}

	for k, origin := range c.AllowedCORSOrigins {
		u, err := url.Parse(origin)
		if err != nil {
			return errors.WithStack(ErrInvalidClientMetadata.WithHintf("Origin URL %s from allowed_cors_origins could not be parsed: %s", origin, err))
		}

		if u.Scheme != "https" && u.Scheme != "http" {
			return errors.WithStack(ErrInvalidClientMetadata.WithHintf("Origin URL %s must use https:// or http:// as HTTP scheme.", origin))
		}

		if u.User != nil && len(u.User.String()) > 0 {
			return errors.WithStack(ErrInvalidClientMetadata.WithHintf("Origin URL %s has HTTP user and/or password set which is not allowed.", origin))
		}

		u.Path = strings.TrimRight(u.Path, "/")
		if len(u.Path)+len(u.RawQuery)+len(u.Fragment) > 0 {
			return errors.WithStack(ErrInvalidClientMetadata.WithHintf("Origin URL %s must have an empty path, query, and fragment but one of the parts is not empty.", origin))
		}

		c.AllowedCORSOrigins[k] = u.String()
	}

	// has to be 0 because it is not supposed to be set
	c.SecretExpiresAt = 0

	if len(c.SectorIdentifierURI) > 0 {
		if err := v.ValidateSectorIdentifierURL(ctx, c.SectorIdentifierURI, c.GetRedirectURIs()); err != nil {
			return err
		}
	}

	if c.UserinfoSignedResponseAlg == "" {
		c.UserinfoSignedResponseAlg = fosite.SigningAlgorithm
	}
	if c.RequestObjectSigningAlgorithm != "" && c.RequestObjectSigningAlgorithm != fosite.SigningAlgorithm {
		return errors.WithStack(ErrInvalidClientMetadata.WithHint("Field request_object_signing_alg must be ML-DSA-87 or omitted."))
	}

	if c.UserinfoSignedResponseAlg != fosite.SigningAlgorithm {
		return errors.WithStack(ErrInvalidClientMetadata.WithHint("Field userinfo_signed_response_alg must be ML-DSA-87 or omitted; alg=none is not supported."))
	}

	if c.IDTokenSignedResponseAlg != "" && !slices.Contains(fosite.SigningAlgorithms, c.IDTokenSignedResponseAlg) {
		return errors.WithStack(ErrInvalidClientMetadata.WithHint("Field id_token_signed_response_alg must be ML-DSA-87 or omitted."))
	}

	redirs := make([]*url.URL, len(c.RedirectURIs))
	for i, r := range c.RedirectURIs {
		if strings.Contains(r, "#") {
			return errors.WithStack(ErrInvalidRedirectURI.WithHint("Redirect URIs must not contain fragments (#)."))
		}
		var err error
		redirs[i], err = url.ParseRequestURI(r)
		if err != nil {
			return errors.WithStack(ErrInvalidRedirectURI.WithHintf("Unable to parse redirect URL: %s", r))
		}
		if fosite.IsDangerousRedirectURIScheme(redirs[i].Scheme) {
			return errors.WithStack(ErrInvalidRedirectURI.WithHintf("Redirect URI scheme %q is not allowed.", redirs[i].Scheme))
		}
		if redirs[i].User != nil {
			return errors.WithStack(ErrInvalidRedirectURI.WithHint("Redirect URIs must not contain userinfo."))
		}
	}

	for _, lifespan := range v.clientLifespans(ctx, c) {
		if lifespan.valid && lifespan.duration <= 0 {
			return errors.WithStack(ErrInvalidClientMetadata.WithHintf("Field %s must be a positive duration.", lifespan.name))
		}
	}

	if c.SubjectType != "" {
		if !slices.Contains(v.r.Config().SubjectTypesSupported(ctx, c), c.SubjectType) {
			return errors.WithStack(ErrInvalidClientMetadata.WithHintf("Subject type %s is not supported by server, only %v are allowed.", c.SubjectType, v.r.Config().SubjectTypesSupported(ctx, c)))
		}
	} else {
		supportedTypes := v.r.Config().SubjectTypesSupported(ctx, c)
		if slices.Contains(supportedTypes, "public") {
			c.SubjectType = "public"
		} else {
			c.SubjectType = supportedTypes[0]
		}
	}

	for _, l := range c.PostLogoutRedirectURIs {
		u, err := url.ParseRequestURI(l)
		if err != nil {
			return errors.WithStack(ErrInvalidClientMetadata.WithHintf("Unable to parse post_logout_redirect_uri: %s", l))
		}

		if fosite.IsDangerousRedirectURIScheme(u.Scheme) {
			return errors.WithStack(ErrInvalidClientMetadata.WithHintf("post_logout_redirect_uri scheme %q is not allowed.", u.Scheme))
		}
		if u.User != nil {
			return errors.WithStack(ErrInvalidClientMetadata.WithHint("post_logout_redirect_uri must not contain userinfo."))
		}

		if !slices.ContainsFunc(redirs, func(r *url.URL) bool {
			return r.Scheme == u.Scheme && r.Hostname() == u.Hostname() && r.Port() == u.Port()
		}) {
			return errors.WithStack(ErrInvalidClientMetadata.
				WithHintf("post_logout_redirect_uri %q must match the domain, port, scheme of at least one of the registered redirect URIs but did not", l),
			)
		}
	}

	if c.AccessTokenStrategy != "" {
		s, err := config.ToAccessTokenStrategyType(c.AccessTokenStrategy)
		if err != nil {
			return errors.WithStack(ErrInvalidClientMetadata.
				WithHintf("invalid access token strategy: %v", err))
		}
		// Canonicalize, just in case.
		c.AccessTokenStrategy = string(s)
	}

	return nil
}

func (v *Validator) ValidateDynamicRegistration(ctx context.Context, c *Client) error {
	if c.Metadata != nil {
		return errors.WithStack(ErrInvalidClientMetadata.WithHint(`"metadata" cannot be set for dynamic client registration`))
	}
	if c.AccessTokenStrategy != "" {
		return errors.WithStack(herodot.ErrBadRequest().WithReasonf("It is not allowed to choose your own access token strategy."))
	}
	if c.SkipConsent {
		return errors.WithStack(ErrInvalidRequest.WithDescription(`"skip_consent" cannot be set for dynamic client registration`))
	}
	if c.SkipLogoutConsent.Bool {
		return errors.WithStack(ErrInvalidRequest.WithDescription(`"skip_logout_consent" cannot be set for dynamic client registration`))
	}
	// A dynamically registered client must not grant itself token lifespans
	// beyond the server-wide ttl.* configuration. Shorter lifespans are fine.
	// Clients created through the admin API are not capped here.
	for _, lifespan := range v.clientLifespans(ctx, c) {
		if lifespan.valid && lifespan.duration > lifespan.max {
			return errors.WithStack(ErrInvalidClientMetadata.WithHintf(
				"Field %s must not exceed the server maximum of %s for dynamic client registration.", lifespan.name, lifespan.max))
		}
	}

	return v.Validate(ctx, c)
}

type clientLifespan struct {
	name     string
	duration time.Duration
	valid    bool
	// max is the server-wide ttl.* lifespan for this token type.
	max time.Duration
}

func (v *Validator) clientLifespans(ctx context.Context, c *Client) []clientLifespan {
	cfg := v.r.Config()
	access := cfg.GetAccessTokenLifespan(ctx)
	id := cfg.GetIDTokenLifespan(ctx)
	refresh := cfg.GetRefreshTokenLifespan(ctx)
	return []clientLifespan{
		{"authorization_code_grant_access_token_lifespan", c.AuthorizationCodeGrantAccessTokenLifespan.Duration, c.AuthorizationCodeGrantAccessTokenLifespan.Valid, access},
		{"authorization_code_grant_id_token_lifespan", c.AuthorizationCodeGrantIDTokenLifespan.Duration, c.AuthorizationCodeGrantIDTokenLifespan.Valid, id},
		{"authorization_code_grant_refresh_token_lifespan", c.AuthorizationCodeGrantRefreshTokenLifespan.Duration, c.AuthorizationCodeGrantRefreshTokenLifespan.Valid, refresh},
		{"client_credentials_grant_access_token_lifespan", c.ClientCredentialsGrantAccessTokenLifespan.Duration, c.ClientCredentialsGrantAccessTokenLifespan.Valid, access},
		{"implicit_grant_access_token_lifespan", c.ImplicitGrantAccessTokenLifespan.Duration, c.ImplicitGrantAccessTokenLifespan.Valid, access},
		{"implicit_grant_id_token_lifespan", c.ImplicitGrantIDTokenLifespan.Duration, c.ImplicitGrantIDTokenLifespan.Valid, id},
		{"jwt_bearer_grant_access_token_lifespan", c.JwtBearerGrantAccessTokenLifespan.Duration, c.JwtBearerGrantAccessTokenLifespan.Valid, access},
		{"refresh_token_grant_id_token_lifespan", c.RefreshTokenGrantIDTokenLifespan.Duration, c.RefreshTokenGrantIDTokenLifespan.Valid, id},
		{"refresh_token_grant_access_token_lifespan", c.RefreshTokenGrantAccessTokenLifespan.Duration, c.RefreshTokenGrantAccessTokenLifespan.Valid, access},
		{"refresh_token_grant_refresh_token_lifespan", c.RefreshTokenGrantRefreshTokenLifespan.Duration, c.RefreshTokenGrantRefreshTokenLifespan.Valid, refresh},
		{"device_authorization_grant_id_token_lifespan", c.DeviceAuthorizationGrantIDTokenLifespan.Duration, c.DeviceAuthorizationGrantIDTokenLifespan.Valid, id},
		{"device_authorization_grant_access_token_lifespan", c.DeviceAuthorizationGrantAccessTokenLifespan.Duration, c.DeviceAuthorizationGrantAccessTokenLifespan.Valid, access},
		{"device_authorization_grant_refresh_token_lifespan", c.DeviceAuthorizationGrantRefreshTokenLifespan.Duration, c.DeviceAuthorizationGrantRefreshTokenLifespan.Valid, refresh},
	}
}

func (v *Validator) ValidateSectorIdentifierURL(ctx context.Context, location string, redirectURIs []string) error {
	l, err := url.Parse(location)
	if err != nil {
		return errors.WithStack(ErrInvalidClientMetadata.WithHintf("Value of sector_identifier_uri could not be parsed because %s.", err))
	}

	if l.Scheme != "https" {
		return errors.WithStack(ErrInvalidClientMetadata.WithDebug("Value sector_identifier_uri must be an HTTPS URL but it is not."))
	}

	req, err := retryablehttp.NewRequestWithContext(ctx, "GET", location, nil)
	if err != nil {
		return errors.WithStack(ErrInvalidClientMetadata.WithDebugf("Value sector_identifier_uri must be an HTTPS URL but it is not: %s", err.Error()))
	}
	response, err := v.r.HTTPClient(ctx).Do(req)
	if err != nil {
		return errors.WithStack(ErrInvalidClientMetadata.WithDebug(fmt.Sprintf("Unable to connect to URL set by sector_identifier_uri: %s", err)))
	}
	defer response.Body.Close() //nolint:errcheck
	response.Body = io.NopCloser(io.LimitReader(response.Body, 5<<20 /* 5 MiB */))

	var urls []string
	if err := json.NewDecoder(response.Body).Decode(&urls); err != nil {
		return errors.WithStack(ErrInvalidClientMetadata.WithDebug(fmt.Sprintf("Unable to decode values from sector_identifier_uri: %s", err)))
	}

	if len(urls) == 0 {
		return errors.WithStack(ErrInvalidClientMetadata.WithDebug("Array from sector_identifier_uri contains no items"))
	}

	for _, r := range redirectURIs {
		if !slices.Contains(urls, r) {
			return errors.WithStack(ErrInvalidClientMetadata.WithDebug(fmt.Sprintf("Redirect URL \"%s\" does not match values from sector_identifier_uri.", r)))
		}
	}

	return nil
}

// strictJWKCheck applies the upstream v26.4.10 strict JWK rules to
// client-registered keys: RSA modulus 2048-4096 bits, Ed25519 key
// sizes exact, HMAC (oct) keys at least 256 bits. Base64url padding
// is rejected at JSON decode time by go-jose.
func strictJWKCheck(k jose.JSONWebKey) error {
	switch key := k.Key.(type) {
	case *rsa.PublicKey:
		if bits := key.N.BitLen(); bits < 2048 || bits > 4096 {
			return ErrInvalidClientMetadata.WithHintf("RSA key size %d bits is outside the allowed 2048-4096 range.", bits)
		}
	case *rsa.PrivateKey:
		if bits := key.N.BitLen(); bits < 2048 || bits > 4096 {
			return ErrInvalidClientMetadata.WithHintf("RSA key size %d bits is outside the allowed 2048-4096 range.", bits)
		}
		if err := key.Validate(); err != nil {
			return ErrInvalidClientMetadata.WithHint("Invalid RSA private key in set.")
		}
	case ed25519.PublicKey:
		if len(key) != ed25519.PublicKeySize {
			return ErrInvalidClientMetadata.WithHint("Invalid Ed25519 public key length in set.")
		}
	case ed25519.PrivateKey:
		if len(key) != ed25519.PrivateKeySize {
			return ErrInvalidClientMetadata.WithHint("Invalid Ed25519 private key length in set.")
		}
	case []byte: // oct / HMAC
		if len(key) < 32 {
			return ErrInvalidClientMetadata.WithHint("HMAC key in set is shorter than 256 bits.")
		}
	}
	return nil
}
