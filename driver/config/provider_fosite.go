// Copyright © 2022 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/pkg/errors"

	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/hydra/v2/fosite/token/jwt"
	"github.com/ory/hydra/v2/x"
)

var _ fosite.GlobalSecretProvider = (*DefaultProvider)(nil)

func (p *DefaultProvider) GetGlobalSecret(ctx context.Context) ([]byte, error) {
	secrets := p.getProvider(ctx).Strings(KeyGetSystemSecret)

	if len(secrets) == 0 {
		p.l.Error("The system secret is not configured. Please provide one in the configuration file or environment variables.")
		return nil, errors.New("global secret is not configured")
	}

	secret := secrets[0]
	if len(secret) < 16 {
		p.l.Errorf("System secret must be undefined or have at least 16 characters but only has %d characters.", len(secret))
		return nil, errors.New("global secret is too short")
	}

	return x.HashStringSecret(secret), nil
}

var _ fosite.RotatedGlobalSecretsProvider = (*DefaultProvider)(nil)

func (p *DefaultProvider) GetRotatedGlobalSecrets(ctx context.Context) ([][]byte, error) {
	secrets := p.getProvider(ctx).Strings(KeyGetSystemSecret)

	if len(secrets) < 2 {
		return nil, nil
	}

	rotated := make([][]byte, len(secrets)-1)
	for i, secret := range secrets[1:] {
		rotated[i] = x.HashStringSecret(secret)
	}

	return rotated, nil
}

var _ fosite.BCryptCostProvider = (*DefaultProvider)(nil)

func (p *DefaultProvider) GetBCryptCost(ctx context.Context) int {
	return p.getProvider(ctx).IntF(KeyBCryptCost, 10)
}

var _ fosite.AccessTokenLifespanProvider = (*DefaultProvider)(nil)

func (p *DefaultProvider) GetAccessTokenLifespan(ctx context.Context) time.Duration {
	return p.getProvider(ctx).DurationF(KeyAccessTokenLifespan, time.Hour)
}

var _ fosite.RefreshTokenLifespanProvider = (*DefaultProvider)(nil)

func (p *DefaultProvider) GetRefreshTokenLifespan(ctx context.Context) time.Duration {
	return p.getProvider(ctx).DurationF(KeyRefreshTokenLifespan, time.Hour*720)
}

var _ fosite.VerifiableCredentialsNonceLifespanProvider = (*DefaultProvider)(nil)

func (p *DefaultProvider) GetVerifiableCredentialsNonceLifespan(ctx context.Context) time.Duration {
	return p.getProvider(ctx).DurationF(KeyVerifiableCredentialsNonceLifespan, time.Hour)
}

var _ fosite.IDTokenLifespanProvider = (*DefaultProvider)(nil)

func (p *DefaultProvider) GetIDTokenLifespan(ctx context.Context) time.Duration {
	return p.getProvider(ctx).DurationF(KeyIDTokenLifespan, time.Hour)
}

var _ fosite.AuthorizeCodeLifespanProvider = (*DefaultProvider)(nil)

func (p *DefaultProvider) GetAuthorizeCodeLifespan(ctx context.Context) time.Duration {
	return p.getProvider(ctx).DurationF(KeyAuthCodeLifespan, time.Minute*10)
}

var _ fosite.ScopeStrategyProvider = (*DefaultProvider)(nil)

func (p *DefaultProvider) GetScopeStrategy(ctx context.Context) fosite.ScopeStrategy {
	if strings.ToLower(p.getProvider(ctx).String(KeyScopeStrategy)) == "wildcard" {
		return fosite.WildcardScopeStrategy
	}
	return fosite.ExactScopeStrategy
}

var _ fosite.JWTScopeFieldProvider = (*DefaultProvider)(nil)

func (p *DefaultProvider) GetJWTScopeField(ctx context.Context) jwt.JWTScopeFieldEnum {
	switch strings.ToLower(p.getProvider(ctx).String(KeyJWTScopeClaimStrategy)) {
	case "string":
		return jwt.JWTScopeFieldString
	case "both":
		return jwt.JWTScopeFieldBoth
	case "list":
		return jwt.JWTScopeFieldList
	default:
		return jwt.JWTScopeFieldUnset
	}
}

func (p *DefaultProvider) GetUseLegacyErrorFormat(context.Context) bool {
	return false
}

var (
	_ fosite.DeviceDPoPRequiredClientsProvider = (*DefaultProvider)(nil)
	_ fosite.DPoPRequiredClientsProvider       = (*DefaultProvider)(nil)
	_ fosite.DPoPConfigProvider                = (*DefaultProvider)(nil)
	_ fosite.IDTokenSigningConfigProvider      = (*DefaultProvider)(nil)
)

// GetIDTokenSigningConfig reads the oauth2.id_token_signing.* block:
// the relying-party readiness gate for ID-token signing algorithms.
// A client receives ID tokens signed with the algorithm it
// advertised in id_token_signed_response_alg; clients that
// advertised nothing get default_algorithm (RS256 per OpenID
// Connect Dynamic Client Registration, so third-party relying
// parties that cannot verify ML-DSA keep working until they opt
// in). allowed_algorithms is the operator allowlist and the
// crypto-agility flip: removing an algorithm stops issuing it to
// every client. Issuance fails closed when the resolved algorithm
// is not allowed or no signing key for it exists.
func (p *DefaultProvider) GetIDTokenSigningConfig(ctx context.Context) fosite.IDTokenSigningConfig {
	provider := p.getProvider(ctx)
	def := fosite.DefaultIDTokenSigningConfig()
	cfg := fosite.IDTokenSigningConfig{
		AllowedAlgorithms: provider.Strings(KeyIDTokenSigningAllowedAlgorithms),
		DefaultAlgorithm:  provider.StringF(KeyIDTokenSigningDefaultAlgorithm, def.DefaultAlgorithm),
	}
	if len(cfg.AllowedAlgorithms) == 0 {
		cfg.AllowedAlgorithms = def.AllowedAlgorithms
	}
	return cfg
}

// GetDPoPConfig reads the oauth2.dpop.* block. Defaults match
// fosite.DefaultDPoPConfig: enabled (Klawu divergence from upstream's
// false, because dpop_required_clients binding is always-on here),
// allowed_algorithms [ML-DSA-44] (the only algorithm this build
// verifies), proof_max_age 60s, proof_max_skew 5s, replay_protection
// jti, nonce_lifetime 2m (only used in nonce mode). The 5s skew
// matches upstream; the CLI signs with its local
// clock, so a CLI machine more than 5s ahead of the server fails
// proof verification until its clock is corrected (or this is raised
// in configuration).
func (p *DefaultProvider) GetDPoPConfig(ctx context.Context) fosite.DPoPConfig {
	provider := p.getProvider(ctx)
	def := fosite.DefaultDPoPConfig()
	cfg := fosite.DPoPConfig{
		Enabled:           provider.BoolF(KeyDPoPEnabled, def.Enabled),
		AllowedAlgorithms: provider.Strings(KeyDPoPAllowedAlgorithms),
		ProofMaxAge:       provider.DurationF(KeyDPoPProofMaxAge, def.ProofMaxAge),
		ProofMaxSkew:      provider.DurationF(KeyDPoPProofMaxSkew, def.ProofMaxSkew),
		ReplayProtection:  provider.StringF(KeyDPoPReplayProtection, def.ReplayProtection),
		NonceLifetime:     provider.DurationF(KeyDPoPNonceLifetime, def.NonceLifetime),
	}
	if len(cfg.AllowedAlgorithms) == 0 {
		cfg.AllowedAlgorithms = def.AllowedAlgorithms
	}
	return cfg
}

// GetDeviceDPoPRequiredClients returns the legacy device-only list of
// clients that must bind codes to a DPoP key
// (oauth2.device_authorization.dpop_required_clients).
func (p *DefaultProvider) GetDeviceDPoPRequiredClients(ctx context.Context) []string {
	return p.getProvider(ctx).Strings(KeyDeviceDPoPRequiredClients)
}

// GetDPoPRequiredClients returns the clients that must bind codes to a
// DPoP key by sending dpop_jkt, on both the authorization endpoint and
// the device authorization endpoint. It is the union of
// oauth2.dpop_required_clients and the legacy
// oauth2.device_authorization.dpop_required_clients key, so a deployment
// that only sets the legacy key (as the live configuration does) keeps
// requiring the binding and gains the authorization-code requirement
// without a config change. To stop requiring the binding for a client,
// remove it from both keys.
func (p *DefaultProvider) GetDPoPRequiredClients(ctx context.Context) []string {
	provider := p.getProvider(ctx)
	required := provider.Strings(KeyDPoPRequiredClients)
	for _, clientID := range provider.Strings(KeyDeviceDPoPRequiredClients) {
		if !slices.Contains(required, clientID) {
			required = append(required, clientID)
		}
	}
	return required
}
