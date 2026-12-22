// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package fosite

import (
	"context"
	"hash"
	"html/template"
	"net/url"
	"time"

	"github.com/hashicorp/go-retryablehttp"

	"github.com/ory/hydra/v2/fosite/i18n"
	"github.com/ory/hydra/v2/fosite/token/jwt"
)

// AuthorizeCodeLifespanProvider returns the provider for configuring the authorization code lifespan.
type AuthorizeCodeLifespanProvider interface {
	// GetAuthorizeCodeLifespan returns the authorization code lifespan.
	GetAuthorizeCodeLifespan(ctx context.Context) time.Duration
}

// RefreshTokenLifespanProvider returns the provider for configuring the refresh token lifespan.
type RefreshTokenLifespanProvider interface {
	// GetRefreshTokenLifespan returns the refresh token lifespan.
	GetRefreshTokenLifespan(ctx context.Context) time.Duration
}

// AccessTokenLifespanProvider returns the provider for configuring the access token lifespan.
type AccessTokenLifespanProvider interface {
	// GetAccessTokenLifespan returns the access token lifespan.
	GetAccessTokenLifespan(ctx context.Context) time.Duration
}

// VerifiableCredentialsNonceLifespanProvider returns the provider for configuring the access token lifespan.
type VerifiableCredentialsNonceLifespanProvider interface {
	// GetNonceLifespan returns the nonce lifespan.
	GetVerifiableCredentialsNonceLifespan(ctx context.Context) time.Duration
}

// IDTokenLifespanProvider returns the provider for configuring the ID token lifespan.
type IDTokenLifespanProvider interface {
	// GetIDTokenLifespan returns the ID token lifespan.
	GetIDTokenLifespan(ctx context.Context) time.Duration
}

// DeviceAndUserCodeLifespanProvider returns the provider for configuring the device and user code lifespan
type DeviceAndUserCodeLifespanProvider interface {
	GetDeviceAndUserCodeLifespan(ctx context.Context) time.Duration
}

// DeviceAndUserCodeLifespanProvider returns the provider for configuring the device and user code lifespan
type UserCodeProvider interface {
	GetUserCodeLength(ctx context.Context) int
	GetUserCodeSymbols(ctx context.Context) []rune
}

// ScopeStrategyProvider returns the provider for configuring the scope strategy.
type ScopeStrategyProvider interface {
	// GetScopeStrategy returns the scope strategy.
	GetScopeStrategy(ctx context.Context) ScopeStrategy
}

// AudienceStrategyProvider returns the provider for configuring the audience strategy.
type AudienceStrategyProvider interface {
	// GetAudienceStrategy returns the audience strategy.
	GetAudienceStrategy(ctx context.Context) AudienceMatchingStrategy
}

// RedirectSecureCheckerProvider returns the provider for configuring the redirect URL security validator.
type RedirectSecureCheckerProvider interface {
	// GetRedirectSecureChecker returns the redirect URL security validator.
	GetRedirectSecureChecker(ctx context.Context) func(context.Context, *url.URL) bool
}

// RefreshTokenScopesProvider returns the provider for configuring the refresh token scopes.
type RefreshTokenScopesProvider interface {
	// GetRefreshTokenScopes returns the refresh token scopes.
	GetRefreshTokenScopes(ctx context.Context) []string
}

// DisableRefreshTokenValidationProvider returns the provider for configuring the refresh token validation.
type DisableRefreshTokenValidationProvider interface {
	// GetDisableRefreshTokenValidation returns the disable refresh token validation flag.
	GetDisableRefreshTokenValidation(ctx context.Context) bool
}

// DeviceProvider returns the provider for configuring the device flow
type DeviceProvider interface {
	GetDeviceVerificationURL(ctx context.Context) string
	GetDeviceAuthTokenPollingInterval(ctx context.Context) time.Duration
}

// DPoPRequiredClientsProvider returns the provider for configuring the
// clients that must bind codes to a DPoP key, on both the authorization
// endpoint (dpop_jkt on the authorization request, RFC 9449 section 10)
// and the device authorization endpoint. It is optional: handlers
// type-assert for it, and a config that does not implement it requires the
// binding for no client (clients may still opt in per request).
type DPoPRequiredClientsProvider interface {
	GetDPoPRequiredClients(ctx context.Context) []string
}

// DeviceDPoPRequiredClientsProvider is the legacy device-only form of
// DPoPRequiredClientsProvider, kept so configurations written before the
// authorization-code binding keep working. Handlers prefer
// DPoPRequiredClientsProvider and fall back to this one; a config that
// implements both must merge the two lists in GetDPoPRequiredClients.
type DeviceDPoPRequiredClientsProvider interface {
	GetDeviceDPoPRequiredClients(ctx context.Context) []string
}

// DPoPConfig mirrors the oauth2.dpop.* configuration block. The shape
// (keys, alg spellings, 8 KiB proof cap) follows upstream Ory so a
// later rebase deletes this instead of translating it. Two Klawu
// divergences are deliberate and documented in the config schema:
// Enabled defaults to true (the fork's dpop_required_clients binding
// is always-on; upstream defaults to false), and the only accepted
// algorithm is ML-DSA-44 (pure post-quantum, ES256 dropped in the dev
// phase; ML-DSA-65/87 proofs exceed the header cap).
type DPoPConfig struct {
	Enabled           bool
	AllowedAlgorithms []string
	ProofMaxAge       time.Duration
	ProofMaxSkew      time.Duration
	// ReplayProtection is "jti" or "nonce". Both modes consume each
	// proof jti once, namespaced by the proof key thumbprint. "nonce"
	// additionally requires a server-issued nonce (RFC 9449 section 8)
	// in token-endpoint proofs: the server answers a proof without a
	// fresh nonce with use_dpop_nonce and a DPoP-Nonce header, and the
	// client retries with that nonce in the proof nonce claim. A nonce
	// is reusable for NonceLifetime, so parallel requests from one
	// client share it and only their jtis must differ.
	ReplayProtection string
	// NonceLifetime is how long a server-issued DPoP nonce stays
	// valid in "nonce" replay-protection mode.
	NonceLifetime time.Duration
}

// DefaultDPoPConfig returns the effective configuration when no
// provider supplies one, and the per-field defaults providers apply
// for unset values.
func DefaultDPoPConfig() DPoPConfig {
	return DPoPConfig{
		Enabled:           true,
		AllowedAlgorithms: []string{"ML-DSA-44"},
		ProofMaxAge:       60 * time.Second,
		ProofMaxSkew:      5 * time.Second,
		ReplayProtection:  "jti",
		NonceLifetime:     2 * time.Minute,
	}
}

// DPoPConfigProvider is optional: handlers type-assert for it and use
// DefaultDPoPConfig when the config does not implement it.
type DPoPConfigProvider interface {
	GetDPoPConfig(ctx context.Context) DPoPConfig
}

// IDTokenSigningConfig is the external relying-party readiness gate
// for ID-token signing algorithms (oauth2.id_token_signing.*).
//
// A client only receives an ID token signed with an algorithm it
// advertised in its id_token_signed_response_alg client metadata
// (OpenID Connect Dynamic Client Registration). Clients that
// advertise nothing get DefaultAlgorithm, which is RS256 per the
// registration spec, so a third-party RP whose JOSE library cannot
// verify ML-DSA keeps working until it opts in. AllowedAlgorithms
// is the operator allowlist: an algorithm removed from it is no
// longer issued to any client, including clients that advertised
// it, which is the crypto-agility flip once every RP is ready
// (drop RS256) or if an algorithm must be retired in a hurry.
// Issuance fails closed when the resolved algorithm is not
// allowed or no signing key for it exists; it never silently
// substitutes a different algorithm.
type IDTokenSigningConfig struct {
	AllowedAlgorithms []string
	DefaultAlgorithm  string
}

// SigningAlgorithms lists every algorithm an ID-token signing key
// can have, classical and post-quantum (ML-DSA, RFC 9964).
var SigningAlgorithms = []string{
	"RS256", "RS384", "RS512",
	"PS256", "PS384", "PS512",
	"ES256", "ES384", "ES512",
	"EdDSA",
	"ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
}

// DefaultIDTokenSigningConfig returns the effective configuration
// when no provider supplies one.
func DefaultIDTokenSigningConfig() IDTokenSigningConfig {
	return IDTokenSigningConfig{
		AllowedAlgorithms: SigningAlgorithms,
		DefaultAlgorithm:  "RS256",
	}
}

// IDTokenSigningConfigProvider is optional: handlers type-assert
// for it and use DefaultIDTokenSigningConfig when the config does
// not implement it.
type IDTokenSigningConfigProvider interface {
	GetIDTokenSigningConfig(ctx context.Context) IDTokenSigningConfig
}

// ResolveIDTokenSigningAlgorithm applies the readiness gate: the
// client's advertised algorithm wins, the configured default
// applies when the client advertised nothing, and the result must
// be on the operator allowlist.
func ResolveIDTokenSigningAlgorithm(clientAlgorithm string, cfg IDTokenSigningConfig) (string, error) {
	alg := clientAlgorithm
	if alg == "" {
		alg = cfg.DefaultAlgorithm
	}
	if alg == "" {
		alg = "RS256"
	}
	allowed := cfg.AllowedAlgorithms
	if len(allowed) == 0 {
		allowed = SigningAlgorithms
	}
	for _, candidate := range allowed {
		if candidate == alg {
			return alg, nil
		}
	}
	return "", ErrServerError.WithHintf("ID token signing algorithm %q is not allowed by oauth2.id_token_signing.allowed_algorithms; the client must advertise a supported algorithm in id_token_signed_response_alg.", alg)
}

// BCryptCostProvider returns the provider for configuring the BCrypt hash cost.
type BCryptCostProvider interface {
	// GetBCryptCost returns the BCrypt  hash cost.
	GetBCryptCost(ctx context.Context) int
}

// AllowedPromptValuesProvider returns the provider for configuring the allowed prompt values.
type AllowedPromptValuesProvider interface {
	// GetAllowedPromptValues returns the allowed prompt values.
	GetAllowedPromptValues(ctx context.Context) int
}

// AccessTokenIssuerProvider returns the provider for configuring the JWT issuer.
type AccessTokenIssuerProvider interface {
	// GetAccessTokenIssuer returns the access token issuer.
	GetAccessTokenIssuer(ctx context.Context) string
}

// IDTokenIssuerProvider returns the provider for configuring the ID token issuer.
type IDTokenIssuerProvider interface {
	// GetIDTokenIssuer returns the ID token issuer.
	GetIDTokenIssuer(ctx context.Context) string
}

// JWTScopeFieldProvider returns the provider for configuring the JWT scope field.
type JWTScopeFieldProvider interface {
	// GetJWTScopeField returns the JWT scope field.
	GetJWTScopeField(ctx context.Context) jwt.JWTScopeFieldEnum
}

// AllowedPromptsProvider returns the provider for configuring the allowed prompts.
type AllowedPromptsProvider interface {
	// GetAllowedPrompts returns the allowed prompts.
	GetAllowedPrompts(ctx context.Context) []string
}

// MinParameterEntropyProvider returns the provider for configuring the minimum parameter entropy.
type MinParameterEntropyProvider interface {
	// GetMinParameterEntropy returns the minimum parameter entropy.
	GetMinParameterEntropy(_ context.Context) int
}

// SanitationAllowedProvider returns the provider for configuring the sanitation white list.
type SanitationAllowedProvider interface {
	// GetSanitationWhiteList is a whitelist of form values that are required by the token endpoint. These values
	// are safe for storage in a database (cleartext).
	GetSanitationWhiteList(ctx context.Context) []string
}

// OmitRedirectScopeParamProvider returns the provider for configuring the omit redirect scope param.
type OmitRedirectScopeParamProvider interface {
	// GetOmitRedirectScopeParam must be set to true if the scope query param is to be omitted
	// in the authorization's redirect URI
	GetOmitRedirectScopeParam(ctx context.Context) bool
}

// EnforcePKCEProvider returns the provider for configuring the enforcement of PKCE.
type EnforcePKCEProvider interface {
	// GetEnforcePKCE returns the enforcement of PKCE.
	GetEnforcePKCE(ctx context.Context) bool
}

// EnforcePKCEForPublicClientsProvider returns the provider for configuring the enforcement of PKCE for public clients.
type EnforcePKCEForPublicClientsProvider interface {
	// GetEnforcePKCEForPublicClients returns the enforcement of PKCE for public clients.
	GetEnforcePKCEForPublicClients(ctx context.Context) bool
}

// EnablePKCEPlainChallengeMethodProvider returns the provider for configuring the enable PKCE plain challenge method.
type EnablePKCEPlainChallengeMethodProvider interface {
	// GetEnablePKCEPlainChallengeMethod returns the enable PKCE plain challenge method.
	GetEnablePKCEPlainChallengeMethod(ctx context.Context) bool
}

// GrantTypeJWTBearerCanSkipClientAuthProvider returns the provider for configuring the grant type JWT bearer can skip client auth.
type GrantTypeJWTBearerCanSkipClientAuthProvider interface {
	// GetGrantTypeJWTBearerCanSkipClientAuth returns the grant type JWT bearer can skip client auth.
	GetGrantTypeJWTBearerCanSkipClientAuth(ctx context.Context) bool
}

// GrantTypeJWTBearerIDOptionalProvider returns the provider for configuring the grant type JWT bearer ID optional.
type GrantTypeJWTBearerIDOptionalProvider interface {
	// GetGrantTypeJWTBearerIDOptional returns the grant type JWT bearer ID optional.
	GetGrantTypeJWTBearerIDOptional(ctx context.Context) bool
}

// GrantTypeJWTBearerIssuedDateOptionalProvider returns the provider for configuring the grant type JWT bearer issued date optional.
type GrantTypeJWTBearerIssuedDateOptionalProvider interface {
	// GetGrantTypeJWTBearerIssuedDateOptional returns the grant type JWT bearer issued date optional.
	GetGrantTypeJWTBearerIssuedDateOptional(ctx context.Context) bool
}

// GrantTypeJWTBearerOmitAssertionAudienceProvider returns the provider for configuring whether the audience from the
// assertion JWT is omitted from the resulting access token in the jwt-bearer grant type.
type GrantTypeJWTBearerOmitAssertionAudienceProvider interface {
	// GetGrantTypeJWTBearerOmitAssertionAudience returns whether the audience from the assertion JWT should be
	// omitted from the resulting access token. The Ory Hydra configuration defaults this to true (omit), as the
	// assertion audience identifies the authorization server rather than the access token's audience (RFC 7523).
	GetGrantTypeJWTBearerOmitAssertionAudience(ctx context.Context) bool
}

// GetJWTMaxDurationProvider returns the provider for configuring the JWT max duration.
type GetJWTMaxDurationProvider interface {
	// GetJWTMaxDuration returns the JWT max duration.
	GetJWTMaxDuration(ctx context.Context) time.Duration
}

// TokenEntropyProvider returns the provider for configuring the token entropy.
type TokenEntropyProvider interface {
	// GetTokenEntropy returns the token entropy.
	GetTokenEntropy(ctx context.Context) int
}

// GlobalSecretProvider returns the provider for configuring the global secret.
type GlobalSecretProvider interface {
	// GetGlobalSecret returns the global secret.
	GetGlobalSecret(ctx context.Context) ([]byte, error)
}

// RotatedGlobalSecretsProvider returns the provider for configuring the rotated global secrets.
type RotatedGlobalSecretsProvider interface {
	// GetRotatedGlobalSecrets returns the rotated global secrets.
	GetRotatedGlobalSecrets(ctx context.Context) ([][]byte, error)
}

// HMACHashingProvider returns the provider for configuring the hash function.
type HMACHashingProvider interface {
	// GetHMACHasher returns the hash function.
	GetHMACHasher(ctx context.Context) func() hash.Hash
}

// GetSecretsHashingProvider provides the client secrets hashing function.
type GetSecretsHashingProvider interface {
	// GetSecretsHasher returns the client secrets hashing function.
	GetSecretsHasher(ctx context.Context) Hasher
}

// SendDebugMessagesToClientsProvider returns the provider for configuring the send debug messages to clients.
type SendDebugMessagesToClientsProvider interface {
	// GetSendDebugMessagesToClients returns the send debug messages to clients.
	GetSendDebugMessagesToClients(ctx context.Context) bool
}

// JWKSFetcherStrategyProvider returns the provider for configuring the JWKS fetcher strategy.
type JWKSFetcherStrategyProvider interface {
	// GetJWKSFetcherStrategy returns the JWKS fetcher strategy.
	GetJWKSFetcherStrategy(ctx context.Context) JWKSFetcherStrategy
}

// HTTPClientProvider returns the provider for configuring the HTTP client.
type HTTPClientProvider interface {
	// GetHTTPClient returns the HTTP client provider.
	GetHTTPClient(ctx context.Context) *retryablehttp.Client
}

// ClientAuthenticationStrategyProvider returns the provider for configuring the client authentication strategy.
type ClientAuthenticationStrategyProvider interface {
	// GetClientAuthenticationStrategy returns the client authentication strategy.
	GetClientAuthenticationStrategy(ctx context.Context) ClientAuthenticationStrategy
}

// ResponseModeHandlerExtensionProvider returns the provider for configuring the response mode handler extension.
type ResponseModeHandlerExtensionProvider interface {
	// GetResponseModeHandlerExtension returns the response mode handler extension.
	GetResponseModeHandlerExtension(ctx context.Context) ResponseModeHandler
}

// MessageCatalogProvider returns the provider for configuring the message catalog.
type MessageCatalogProvider interface {
	// GetMessageCatalog returns the message catalog.
	GetMessageCatalog(ctx context.Context) i18n.MessageCatalog
}

// FormPostHTMLTemplateProvider returns the provider for configuring the form post HTML template.
type FormPostHTMLTemplateProvider interface {
	// GetFormPostHTMLTemplate returns the form post HTML template.
	GetFormPostHTMLTemplate(ctx context.Context) *template.Template
}

type TokenURLProvider interface {
	// GetTokenURLs returns the token URL.
	GetTokenURLs(ctx context.Context) []string
}

// AuthorizeEndpointHandlersProvider returns the provider for configuring the authorize endpoint handlers.
type AuthorizeEndpointHandlersProvider interface {
	// GetAuthorizeEndpointHandlers returns the authorize endpoint handlers.
	GetAuthorizeEndpointHandlers(ctx context.Context) AuthorizeEndpointHandlers
}

// TokenEndpointHandlersProvider returns the provider for configuring the token endpoint handlers.
type TokenEndpointHandlersProvider interface {
	// GetTokenEndpointHandlers returns the token endpoint handlers.
	GetTokenEndpointHandlers(ctx context.Context) TokenEndpointHandlers
}

// TokenIntrospectionHandlersProvider returns the provider for configuring the token introspection handlers.
type TokenIntrospectionHandlersProvider interface {
	// GetTokenIntrospectionHandlers returns the token introspection handlers.
	GetTokenIntrospectionHandlers(ctx context.Context) TokenIntrospectionHandlers
}

// RevocationHandlersProvider returns the provider for configuring the revocation handlers.
type RevocationHandlersProvider interface {
	// GetRevocationHandlers returns the revocation handlers.
	GetRevocationHandlers(ctx context.Context) RevocationHandlers
}

// PushedAuthorizeEndpointHandlersProvider returns the provider for configuring the PAR handlers.
type PushedAuthorizeRequestHandlersProvider interface {
	// GetPushedAuthorizeEndpointHandlers returns the handlers.
	GetPushedAuthorizeEndpointHandlers(ctx context.Context) PushedAuthorizeEndpointHandlers
}

// UseLegacyErrorFormatProvider returns the provider for configuring whether to use the legacy error format.
//
// DEPRECATED: Do not use this flag anymore.
type UseLegacyErrorFormatProvider interface {
	// GetUseLegacyErrorFormat returns whether to use the legacy error format.
	//
	// DEPRECATED: Do not use this flag anymore.
	GetUseLegacyErrorFormat(ctx context.Context) bool
}

// PushedAuthorizeRequestConfigProvider is the configuration provider for pushed
// authorization request.
type PushedAuthorizeRequestConfigProvider interface {
	// GetPushedAuthorizeRequestURIPrefix is the request URI prefix. This is
	// usually 'urn:ietf:params:oauth:request_uri:'.
	GetPushedAuthorizeRequestURIPrefix(ctx context.Context) string

	// GetPushedAuthorizeContextLifespan is the lifespan of the short-lived PAR context.
	GetPushedAuthorizeContextLifespan(ctx context.Context) time.Duration

	// EnforcePushedAuthorize indicates if PAR is enforced. In this mode, a client
	// cannot pass authorize parameters at the 'authorize' endpoint. The 'authorize' endpoint
	// must contain the PAR request_uri.
	EnforcePushedAuthorize(ctx context.Context) bool
}

// DeviceEndpointHandlersProvider returns the provider for setting up the Device handlers.
type DeviceEndpointHandlersProvider interface {
	// GetDeviceEndpointHandlers returns the handlers.
	GetDeviceEndpointHandlers(ctx context.Context) DeviceEndpointHandlers
}
