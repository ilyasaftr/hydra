// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package dpop

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/ory/x/errorsx"

	"github.com/ory/hydra/v2/fosite"
)

// Package dpop implements a Klawu profile of RFC 9449 (DPoP) binding for
// the authorization code grant (RFC 9449 section 10) and the RFC 8628
// device authorization grant. It is not an implementation of any IETF
// draft for DPoP in the device flow; the profile is:
//
//   - The client binds a code to its key by sending dpop_jkt (the
//     SHA-512 JWK thumbprint of its public key, jkt#S512 per
//     draft-skokan-oauth-additional-hashes-04, named by
//     dpop_jkt_method=S512) at authorization time: on the
//     authorization request for the code flow, or at device authorization
//     time for the device flow. Clients listed in the required-clients
//     configuration, and clients registered with the RFC 9449 section 5
//     dpop_bound_access_tokens_required metadata, must do so; other
//     clients may opt in and are then bound just the same. A must-bind
//     client must never receive an unbound access token on any grant:
//     direct token-endpoint grants (client_credentials, password,
//     jwt-bearer) bind from a proof presented with the request, and an
//     unbound refresh token of a must-bind client cannot be redeemed.
//   - Redeeming a bound code (a device-code poll, or the authorization
//     code token exchange) must carry a fresh DPoP proof signed by the
//     bound key. In addition to the RFC 9449 proof checks, the proof must
//     contain c_s512, the base64url SHA-512 hash of the code as presented
//     (the OpenID Connect Key Binding code hash), so a proof cannot be
//     replayed against another code.
//   - ML-DSA-87 proofs with an embedded public AKP JWK are accepted
//     for every client (CNSA-2.0-aligned profile; the proof cap is
//     16 KiB to fit them). ES256 proofs with an embedded EC P-256 JWK
//     are a named CNSA exception accepted only for clients listed in
//     oauth2.dpop.es256_allowed_clients (first-party mobile clients
//     whose OS has hardware ES256 but no hardware ML-DSA-87); every
//     other client, klawu-cli included, stays ML-DSA-87 only.
//     The optional
//     exp/nbf claims and JWK use member that common DPoP libraries
//     emit are tolerated and validated; everything else outside the
//     allowlists is still rejected.
//   - Replay protection (oauth2.dpop.replay_protection) always
//     consumes each proof jti once, namespaced by the proof key
//     thumbprint, and proofs must be fresh (proof_max_age, 60s by
//     default). In "nonce" mode the token endpoint additionally
//     requires a server-issued nonce (RFC 9449 section 8): a proof
//     without a fresh nonce is answered use_dpop_nonce with a
//     DPoP-Nonce header, after the bound key is proven, so the
//     challenge is not an oracle for code existence or state. The
//     nonce is a stateless HMAC reusable for nonce_lifetime (2m by
//     default), so parallel requests share it and only their jtis
//     must differ. The device authorization endpoint never requires
//     a nonce. A nonce claim presented in "jti" mode is tolerated
//     and ignored, so rolling the mode back does not strand clients
//     that still hold one.
//   - Configuration is the oauth2.dpop.* block (enabled,
//     allowed_algorithms, proof_max_age, proof_max_skew,
//     replay_protection, nonce_lifetime), mirroring upstream Ory's
//     shape.
//     dpop_required_clients, dpop_jkt, and c_s512 are Klawu extensions
//     with no upstream equivalent; dpop_bound_access_tokens_required is
//     the standard RFC 9449 client metadata member.
//   - Bound tokens are labeled token_type "DPoP" in the token response
//     (RFC 9449 section 5) and in introspection (section 6.2), with
//     cnf jkt#S512 as a top-level claim in JWT access tokens (section 6.1)
//     and in introspection. Unbound tokens keep the existing bearer
//     label. A resource server must still check cnf jkt#S512 and require a
//     proof from that key before accepting a bound token.
//
// A stolen code is therefore useless without the bound private key, and
// the code state (pending, denied, expired, already used) is only
// disclosed to a request that proves possession of that key.

const (
	// Header is the HTTP header carrying the DPoP proof (RFC 9449 §4).
	Header = "DPoP"

	// maxProofSize bounds proof parsing work per request.
	maxProofSize = 16 << 10

	// Algorithm is the DPoP signature algorithm accepted for every
	// client.
	Algorithm = fosite.SigningAlgorithm

	// ES256Algorithm is the classical fallback accepted only for
	// clients in DPoPConfig.ES256AllowedClients.
	ES256Algorithm = "ES256"

	// proofMaxLifetime bounds exp-iat when an exp claim is present, so a
	// proof cannot declare a validity window far beyond the iat window.
	proofMaxLifetime = 300 * time.Second
	proofBlacklist   = 2 * time.Minute
	maxJTICharCount  = 255
)

// Endpoint paths, relative to the configured issuer URL. The htu claim is
// checked against issuer + path, never against the request Host header, so
// a proof cannot be minted for a spoofed host.
const (
	DeviceAuthPath = "/oauth2/device/auth"
	TokenPath      = fosite.DPoPTokenEndpointPath
)

// ErrWrongKey marks a proof that is well-formed and validly signed, but
// by a key other than the one the code is bound to. Callers must map it
// to a generic invalid_grant, identical to an unknown code, so redemption
// cannot be used as an oracle for the bound key or code state.
var ErrWrongKey = errors.New("dpop proof key does not match the bound key")

// ErrReplay marks a proof whose jti was already consumed.
var ErrReplay = errors.New("dpop proof jti already used")

// ErrUseNonce marks an otherwise valid token-endpoint proof that
// carries no fresh server-issued nonce in nonce replay-protection
// mode. Callers map it to use_dpop_nonce; the response carries a
// fresh DPoP-Nonce header and neither the grant nor the proof jti is
// consumed. It is only returned after the bound key is proven, so it
// never discloses code existence or state to a wrong key.
var ErrUseNonce = errors.New("dpop proof must include a server-issued nonce")

// ErrStorage marks a replay-store failure. Verification fails closed:
// no state is disclosed and no token is issued.
var ErrStorage = errors.New("dpop proof replay store failure")

// ErrDisabled marks DPoP use while oauth2.dpop.enabled is false.
var ErrDisabled = errors.New("dpop is disabled by configuration")

// Policy resolves the effective oauth2.dpop.* configuration from
// config, or the defaults when config does not provide it.
func Policy(ctx context.Context, config any) fosite.DPoPConfig {
	if p, ok := config.(fosite.DPoPConfigProvider); ok {
		return p.GetDPoPConfig(ctx)
	}
	return fosite.DefaultDPoPConfig()
}

// validatePolicy fails closed on configuration this build cannot honor:
// an algorithm other than ML-DSA-87 or ES256, ES256 without a
// non-empty es256_allowed_clients list (or the list without ES256 in
// allowed_algorithms), a replay mode other than jti or
// nonce, or nonsensical proof and nonce windows. Silently ignoring
// such values would advertise or accept something different from what
// was configured.
func validatePolicy(cfg fosite.DPoPConfig) error {
	if !cfg.Enabled {
		return ErrDisabled
	}
	if len(cfg.AllowedAlgorithms) == 0 {
		return errors.New("dpop allowed_algorithms must not be empty")
	}
	for _, alg := range cfg.AllowedAlgorithms {
		if alg != Algorithm && alg != ES256Algorithm {
			return fmt.Errorf("dpop algorithm %q is not supported, only %s and %s", alg, Algorithm, ES256Algorithm)
		}
	}
	if slices.Contains(cfg.AllowedAlgorithms, ES256Algorithm) != (len(cfg.ES256AllowedClients) > 0) {
		return errors.New("dpop ES256 requires both allowed_algorithms to list ES256 and a non-empty es256_allowed_clients")
	}
	if cfg.ReplayProtection != "jti" && cfg.ReplayProtection != "nonce" {
		return fmt.Errorf("dpop replay_protection %q is not supported, only jti or nonce", cfg.ReplayProtection)
	}
	if cfg.ProofMaxAge <= 0 || cfg.ProofMaxSkew < 0 {
		return errors.New("dpop proof_max_age must be positive and proof_max_skew must not be negative")
	}
	if cfg.ReplayProtection == "nonce" && cfg.NonceLifetime <= 0 {
		return errors.New("dpop nonce_lifetime must be positive in nonce replay-protection mode")
	}
	return nil
}

// jtiBlacklist is the replay store. The SQL persister and the memory store
// both implement it through fosite.ClientManager; SetClientAssertionJWT must
// insert atomically and return fosite.ErrJTIKnown for a known jti.
type jtiBlacklist interface {
	SetClientAssertionJWT(ctx context.Context, jti string, exp time.Time) error
}

func blacklistFromStorage(storage any) (jtiBlacklist, bool) {
	if s, ok := storage.(fosite.Storage); ok {
		return s.FositeClientManager(), true
	}
	b, ok := storage.(jtiBlacklist)
	return b, ok
}

// RequiredClients returns the configured clients that must bind codes to
// a DPoP key, or nil if the config does not provide the setting. The
// generalized provider is preferred; the device-only provider is the
// legacy fallback for configurations that only implement that one. A
// provider that implements both is responsible for merging the two lists
// (the Hydra config provider unions the generalized and legacy keys), so
// this function never merges on its own and cannot double-count.
func RequiredClients(ctx context.Context, config any) []string {
	if p, ok := config.(fosite.DPoPRequiredClientsProvider); ok {
		return p.GetDPoPRequiredClients(ctx)
	}
	if p, ok := config.(fosite.DeviceDPoPRequiredClientsProvider); ok {
		return p.GetDeviceDPoPRequiredClients(ctx)
	}
	return nil
}

// IsRequiredClient reports whether clientID is named in the
// required-clients configuration: a config-listed, gated first-party
// client. Those clients' refresh tokens are redeemed through a
// sender-constrained gate in front of Hydra (the edge blocks direct
// refresh for them), so the refresh handler does not re-verify a proof
// for them; see VerifyBoundRefresh. This is deliberately narrower than
// ClientMustBind: a client that only carries the
// dpop_bound_access_tokens_required registration metadata refreshes
// directly at Hydra and gets no such exemption.
func IsRequiredClient(ctx context.Context, config any, clientID string) bool {
	return slices.Contains(RequiredClients(ctx, config), clientID)
}

// ClientMustBind reports whether client must only ever receive
// DPoP-bound access tokens: either it is named in the required-clients
// configuration, or it was registered with the RFC 9449 section 5
// dpop_bound_access_tokens_required client metadata. Registration
// alone is sufficient; no configuration edit per client is needed.
func ClientMustBind(ctx context.Context, config any, client fosite.Client) bool {
	if client == nil {
		return false
	}
	if IsRequiredClient(ctx, config, client.GetID()) {
		return true
	}
	bc, ok := client.(fosite.ClientWithDPoPBoundAccessTokens)
	return ok && bc.IsDPoPBoundAccessTokensRequired()
}

// ValidateBindingParameter checks the dpop_jkt form parameter of an
// authorization or device authorization request. A duplicate or malformed
// value, or a missing value for a client that must bind, is an
// invalid_request and no code may be issued; requiredHint explains the
// missing case for the flow at hand. It returns the validated thumbprint,
// or "" for an unbound request from a client that may opt out.
func ValidateBindingParameter(form url.Values, required bool, requiredHint string) (string, error) {
	values := form[fosite.DPoPJKTFormParameter]
	if len(values) > 1 {
		return "", errorsx.WithStack(fosite.ErrInvalidRequest.WithHint("The dpop_jkt parameter must not be sent more than once."))
	}
	methods := form[fosite.DPoPJKTMethodFormParameter]
	if len(methods) > 1 {
		return "", errorsx.WithStack(fosite.ErrInvalidRequest.WithHint("The dpop_jkt_method parameter must not be sent more than once."))
	}
	jkt := ""
	if len(values) == 1 {
		jkt = values[0]
		if !ValidJKT(jkt) {
			return "", errorsx.WithStack(fosite.ErrInvalidRequest.WithHint("The dpop_jkt parameter must be the base64url-encoded SHA-512 thumbprint of the DPoP public key."))
		}
		if len(methods) != 1 || methods[0] != fosite.DPoPJKTMethodS512 {
			return "", errorsx.WithStack(fosite.ErrInvalidRequest.WithHint("The dpop_jkt parameter must be accompanied by dpop_jkt_method=S512."))
		}
	} else if len(methods) == 1 {
		return "", errorsx.WithStack(fosite.ErrInvalidRequest.WithHint("The dpop_jkt_method parameter must not be sent without dpop_jkt."))
	}
	if jkt == "" && required {
		return "", errorsx.WithStack(fosite.ErrInvalidRequest.WithHint(requiredHint))
	}
	return jkt, nil
}

// ValidateAuthorizeBinding enforces the binding parameter on an
// authorization request. It runs before login and consent in the Hydra
// handler (so a required client without dpop_jkt fails fast instead of
// after consent) and again in the fosite authorize handlers that issue
// the code or implicit token, for embeddings that do not go through the
// Hydra handler. It is stateless, so running it twice is harmless.
func ValidateAuthorizeBinding(ctx context.Context, config any, ar fosite.AuthorizeRequester) error {
	if !Policy(ctx, config).Enabled &&
		(len(ar.GetRequestForm()[fosite.DPoPJKTFormParameter]) > 0 ||
			ClientMustBind(ctx, config, ar.GetClient())) {
		return errorsx.WithStack(fosite.ErrInvalidRequest.WithHint("DPoP is disabled by configuration (oauth2.dpop.enabled)."))
	}
	_, err := ValidateBindingParameter(
		ar.GetRequestForm(),
		ClientMustBind(ctx, config, ar.GetClient()),
		"This client must bind the authorization code to a DPoP key by sending dpop_jkt.",
	)
	return err
}

// HeadersFromContext returns the DPoP proof header values of the raw
// request the caller put in the context under fosite.RequestContextKey,
// or nil if there is none.
func HeadersFromContext(ctx context.Context) []string {
	if req, ok := ctx.Value(fosite.RequestContextKey).(*http.Request); ok && req != nil {
		return req.Header.Values(Header)
	}
	return nil
}

// VerifyBoundCode requires a valid DPoP proof for redeeming a bound code
// at the token endpoint, consuming the proof jti on success. An empty
// jkt means the code is unbound and redemption proceeds as before. The
// returned error is already mapped for the client: a wrong key is the
// generic invalid_grant, a missing, malformed, replayed or mismatched
// proof is invalid_dpop_proof, and a replay-store failure fails closed.
// Callers must run this before disclosing code state, before revoking
// tokens for a reused code, and before anything that consumes the code
// (PKCE session deletion, code invalidation), so a failed proof leaves
// the grant intact for the right key.
func VerifyBoundCode(ctx context.Context, storage, config any, clientID, jkt, code string) error {
	if jkt == "" {
		return nil
	}
	err := VerifyProof(ctx, storage, config, HeadersFromContext(ctx), Expectation{
		ClientID:        clientID,
		HTU:             IssuerEndpoint(ctx, config, TokenPath),
		BoundJKT:        jkt,
		Code:            code,
		RequireCodeHash: true,
		RequireNonce:    Policy(ctx, config).ReplayProtection == "nonce",
	}, time.Now().UTC())
	if err != nil {
		return MapProofError(err)
	}
	return nil
}

// VerifyBoundRefresh requires a valid DPoP proof for redeeming a
// DPoP-bound refresh token at the token endpoint, consuming the proof
// jti on success. Without it a stolen bound refresh token could mint
// fresh bound access tokens indefinitely, even though using them needs
// the key. The proof carries no c_s512 (there is no code) and, in
// nonce replay-protection mode, must carry a fresh server nonce, so
// the client gets the same use_dpop_nonce round trip as code
// redemption. Error mapping matches VerifyBoundCode, and a failed
// proof does not consume or rotate the refresh token.
//
// Config-listed clients (IsRequiredClient) are exempt from the proof
// check: they are first-party, the edge blocks their direct refresh at
// Hydra, and their refresh is sender-constrained at the gate in front
// of Hydra, which forwards without a proof Hydra could verify (the
// proof there is made for the gate URL). Every other bound client,
// including one bound only by its dpop_bound_access_tokens_required
// registration metadata, refreshes directly at Hydra and must prove
// here.
//
// An unbound refresh token (empty jkt) of a must-bind client is
// rejected outright, config-listed or not: redeeming it would mint
// the unbound access tokens the client must never receive. The token
// is not consumed; the client must re-authorize with binding.
func VerifyBoundRefresh(ctx context.Context, storage, config any, client fosite.Client, jkt string) error {
	if jkt == "" {
		if ClientMustBind(ctx, config, client) {
			return errorsx.WithStack(fosite.ErrInvalidGrant.WithHint("This client requires DPoP-bound access tokens, but the refresh token is not DPoP-bound. Re-authorize with a DPoP key binding."))
		}
		return nil
	}
	if IsRequiredClient(ctx, config, client.GetID()) {
		return nil
	}
	err := VerifyProof(ctx, storage, config, HeadersFromContext(ctx), Expectation{
		ClientID:     client.GetID(),
		HTU:          IssuerEndpoint(ctx, config, TokenPath),
		BoundJKT:     jkt,
		RequireNonce: Policy(ctx, config).ReplayProtection == "nonce",
	}, time.Now().UTC())
	if err != nil {
		return MapProofError(err)
	}
	return nil
}

// BindDirectGrant enforces DPoP binding on a direct token-endpoint
// grant that has no code to bind at authorization time
// (client_credentials, password, jwt-bearer). A must-bind client
// (ClientMustBind) must present a valid DPoP proof for the token
// endpoint; the issued access token (and refresh token, where the
// grant creates one) is bound to the proof key. A client that is not
// must-bind but presents a proof opts in and is bound just the same,
// so a proof is never silently ignored in favor of a bearer token.
//
// On success the binding is recorded on the requester exactly as code
// redemption records it: the server-stamped dpop_jkt form value
// (overwriting any client-supplied one) and the session cnf jkt#S512 extra
// claim, so token_type, introspection, and refresh retention work
// unchanged. Callers must persist the requester with the dpop_jkt form
// value retained (Sanitize allowlist) and label the response with
// fosite.AccessTokenType. A missing or invalid proof for a must-bind
// client is invalid_dpop_proof (use_dpop_nonce in nonce mode) and no
// token may be issued.
func BindDirectGrant(ctx context.Context, storage, config any, request fosite.AccessRequester) error {
	headers := HeadersFromContext(ctx)
	if len(headers) == 0 {
		if ClientMustBind(ctx, config, request.GetClient()) {
			if !Policy(ctx, config).Enabled {
				return errorsx.WithStack(fosite.ErrInvalidRequest.WithHint("DPoP is disabled by configuration (oauth2.dpop.enabled)."))
			}
			return errorsx.WithStack(fosite.ErrInvalidDPoPProof.WithHint("This client requires DPoP-bound access tokens; present a DPoP proof for the token endpoint."))
		}
		request.GetRequestForm().Del(fosite.DPoPJKTFormParameter)
		return nil
	}
	thumbprint, err := verifyProof(ctx, storage, config, headers, Expectation{
		ClientID:     request.GetClient().GetID(),
		HTU:          IssuerEndpoint(ctx, config, TokenPath),
		RequireNonce: Policy(ctx, config).ReplayProtection == "nonce",
	}, time.Now().UTC())
	if err != nil {
		return MapProofError(err)
	}
	request.GetRequestForm().Set(fosite.DPoPJKTFormParameter, thumbprint)
	fosite.SetDPoPConfirmation(request.GetSession(), thumbprint)
	return nil
}

// BindOnProofIfPresented binds an unbound grant when the client
// presents a DPoP proof at the token endpoint (upstream opt-in
// semantics): a presented proof is never silently ignored in favor
// of bearer tokens. No proof leaves the grant unbound. code is set
// for authorization-code redemption, where a presented proof must
// also carry the c_s512 code hash.
func BindOnProofIfPresented(ctx context.Context, storage, config any, request fosite.AccessRequester, code string) error {
	headers := HeadersFromContext(ctx)
	if len(headers) == 0 {
		// No proof: a client-supplied dpop_jkt must not invent a binding.
		request.GetRequestForm().Del(fosite.DPoPJKTFormParameter)
		return nil
	}
	thumbprint, err := verifyProof(ctx, storage, config, headers, Expectation{
		ClientID:        request.GetClient().GetID(),
		HTU:             IssuerEndpoint(ctx, config, TokenPath),
		Code:            code,
		RequireCodeHash: code != "",
		RequireNonce:    Policy(ctx, config).ReplayProtection == "nonce",
	}, time.Now().UTC())
	if err != nil {
		return MapProofError(err)
	}
	request.GetRequestForm().Set(fosite.DPoPJKTFormParameter, thumbprint)
	fosite.SetDPoPConfirmation(request.GetSession(), thumbprint)
	return nil
}

// VerifyResourceProof verifies a DPoP proof presented to a resource
// endpoint Hydra itself serves (userinfo, credentials): the proof
// must be from the bound key, for this method and endpoint URL, and
// carry ath#S512 over the access token.
func VerifyResourceProof(ctx context.Context, storage, config any, clientID, boundJKT, method, path, accessToken string) error {
	sum := sha512.Sum512([]byte(accessToken))
	err := VerifyProof(ctx, storage, config, HeadersFromContext(ctx), Expectation{
		ClientID:        clientID,
		HTU:             IssuerEndpoint(ctx, config, path),
		HTM:             method,
		BoundJKT:        boundJKT,
		AccessTokenHash: base64.RawURLEncoding.EncodeToString(sum[:]),
	}, time.Now().UTC())
	if err != nil {
		return MapProofError(err)
	}
	return nil
}

// IssuerEndpoint derives the public endpoint URL for path from the configured
// issuer URL. It returns "" if no usable issuer is configured, in which case
// proof verification fails closed.
func IssuerEndpoint(ctx context.Context, config any, path string) string {
	return fosite.DPoPEndpointURL(ctx, config, path)
}

// ValidJKT reports whether s is a well-formed SHA-512 JWK thumbprint
// (jkt#S512): 86 base64url characters decoding to 64 bytes, in
// canonical encoding.
func ValidJKT(s string) bool {
	if len(s) != 86 {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(b) == sha512.Size &&
		base64.RawURLEncoding.EncodeToString(b) == s
}

// Expectation describes what a DPoP proof must prove.
type Expectation struct {
	// ClientID is the client redeeming the grant; ES256 proofs are
	// accepted only when it is in DPoPConfig.ES256AllowedClients.
	ClientID string
	// HTU is the exact public endpoint URL the proof must be made for.
	HTU string
	// BoundJKT is the thumbprint the proof key must match.
	BoundJKT string
	// Code is the code as presented, hashed into the c_s512 claim when
	// RequireCodeHash is set.
	Code string
	// RequireCodeHash requires the c_s512 claim to hash Code. It is false
	// at device authorization time, where no code exists yet and c_s512
	// must be absent.
	RequireCodeHash bool
	// RequireNonce requires a fresh server-issued nonce in the proof
	// nonce claim (RFC 9449 section 8). It is set for token-endpoint
	// redemption in nonce replay-protection mode, and never at device
	// authorization time.
	RequireNonce bool
	// HTM is the HTTP method the proof must be made for. Empty means
	// POST (token endpoint); resource endpoints pass their own method.
	HTM string
	// AccessTokenHash, when set, requires an ath#S512 claim equal to
	// the base64url SHA-512 of the access token (resource endpoints).
	AccessTokenHash string
}

// VerifyProof checks the single DPoP header value against exp and, on
// success, atomically consumes the proof jti so the proof cannot be
// replayed, including on a later device poll that returns
// authorization_pending.
//
// Error mapping is the caller's job: ErrWrongKey must become a generic
// invalid_grant, ErrReplay and malformed proofs invalid_dpop_proof, and
// any other error (replay-store failure) must fail closed.
func VerifyProof(ctx context.Context, storage, config any, headers []string, exp Expectation, now time.Time) error {
	_, err := verifyProof(ctx, storage, config, headers, exp, now)
	return err
}

// verifyProof is VerifyProof returning the proof key thumbprint, for
// direct grants that bind to whichever key proved possession. An empty
// exp.BoundJKT accepts any key; a set one must match (ErrWrongKey).
func verifyProof(ctx context.Context, storage, config any, headers []string, exp Expectation, now time.Time) (string, error) {
	cfg := Policy(ctx, config)
	if err := validatePolicy(cfg); err != nil {
		return "", err
	}
	if len(headers) != 1 {
		return "", fmt.Errorf("expected exactly one DPoP header, got %d", len(headers))
	}
	proof := headers[0]
	if len(proof) == 0 || len(proof) > maxProofSize {
		return "", errors.New("dpop proof has an invalid size")
	}
	if exp.HTU == "" {
		return "", errors.New("no issuer URL configured to verify dpop htu against")
	}

	pub, alg, thumbprint, err := proofKey(proof, cfg)
	if err != nil {
		return "", err
	}
	if alg == ES256Algorithm && !slices.Contains(cfg.ES256AllowedClients, exp.ClientID) {
		return "", errors.New("dpop ES256 proofs are not accepted for this client")
	}

	// Verify the signature with go-jose, restricted to the configured
	// allowlist, and read the claims from the verified payload only.
	allowed := make([]jose.SignatureAlgorithm, len(cfg.AllowedAlgorithms))
	for i, alg := range cfg.AllowedAlgorithms {
		allowed[i] = jose.SignatureAlgorithm(alg)
	}
	jws, err := jose.ParseSignedCompact(proof, allowed)
	if err != nil {
		return "", fmt.Errorf("parse dpop proof: %w", err)
	}
	payload, err := jws.Verify(pub)
	if err != nil {
		return "", fmt.Errorf("verify dpop proof signature: %w", err)
	}

	claims, err := parseProofClaims(payload)
	if err != nil {
		return "", err
	}
	if err := claims.validate(exp, now, cfg); err != nil {
		return "", err
	}
	if exp.BoundJKT != "" && subtle.ConstantTimeCompare([]byte(thumbprint), []byte(exp.BoundJKT)) != 1 {
		return "", ErrWrongKey
	}

	// The nonce challenge comes after the bound key is proven, so a
	// wrong key still gets the generic invalid_grant and learns
	// nothing about the code. The jti is not consumed on a challenge:
	// the client retries with the issued nonce and a fresh proof.
	if exp.RequireNonce {
		secrets, err := fosite.DPoPNonceSecrets(ctx, config)
		if err != nil {
			return "", fmt.Errorf("%w: dpop nonce secrets: %w", ErrStorage, err)
		}
		if !claims.hasNonce || !fosite.VerifyDPoPNonce(secrets, claims.nonce, exp.HTU, now, cfg.NonceLifetime, cfg.ProofMaxSkew) {
			return "", ErrUseNonce
		}
	}

	blacklist, ok := blacklistFromStorage(storage)
	if !ok {
		return "", fmt.Errorf("%w: storage does not provide a jti blacklist", ErrStorage)
	}
	// Namespaced by thumbprint so one key cannot burn another key's jtis.
	key := "dpop:" + thumbprint + ":" + claims.jti
	// Retention must cover the whole acceptance window plus margin:
	// if proof_max_age is raised, a fixed short retention would let
	// the jti row expire while the proof is still acceptable.
	retention := proofBlacklist
	if window := cfg.ProofMaxAge + cfg.ProofMaxSkew + time.Hour; window > retention {
		retention = window
	}
	if err := blacklist.SetClientAssertionJWT(ctx, key, claims.iat.Add(retention)); err != nil {
		if errors.Is(err, fosite.ErrJTIKnown) {
			return "", ErrReplay
		}
		return "", fmt.Errorf("%w: consume dpop proof jti: %w", ErrStorage, err)
	}
	return thumbprint, nil
}

// proofKey validates the JOSE header and returns the embedded public
// key, its algorithm, and its SHA-512 (jkt#S512) thumbprint. Only
// typ, alg and jwk header parameters are allowed. ML-DSA-87 proofs
// carry a public AKP JWK (RFC 9964); ES256 proofs carry a public EC
// P-256 JWK. Private parameters and any other member are rejected
// (RFC 9449 section 4.2). The optional JWK use member that common
// DPoP libraries emit is tolerated only as sig; kid, crit and any
// other extra parameter are still rejected.
func proofKey(proof string, cfg fosite.DPoPConfig) (any, string, string, error) {
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return nil, "", "", errors.New("dpop proof is not a compact JWS")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, "", "", fmt.Errorf("decode dpop proof header: %w", err)
	}
	var header map[string]json.RawMessage
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, "", "", fmt.Errorf("parse dpop proof header: %w", err)
	}
	for name := range header {
		if !slices.Contains([]string{"typ", "alg", "jwk"}, name) {
			return nil, "", "", fmt.Errorf("dpop proof header parameter %q is not allowed", name)
		}
	}
	var typ, alg string
	if err := json.Unmarshal(header["typ"], &typ); err != nil || typ != "dpop+jwt" {
		return nil, "", "", errors.New("dpop proof typ must be dpop+jwt")
	}
	if err := json.Unmarshal(header["alg"], &alg); err != nil || !slices.Contains(cfg.AllowedAlgorithms, alg) {
		return nil, "", "", fmt.Errorf("dpop proof alg %q is not allowed", alg)
	}
	var jwk map[string]string
	if err := json.Unmarshal(header["jwk"], &jwk); err != nil {
		return nil, "", "", fmt.Errorf("parse dpop proof jwk: %w", err)
	}
	if use, ok := jwk["use"]; ok && use != "sig" {
		return nil, "", "", errors.New("dpop proof jwk use must be sig")
	}
	switch alg {
	case Algorithm:
		for name := range jwk {
			if !slices.Contains([]string{"kty", "alg", "pub", "use"}, name) {
				return nil, "", "", fmt.Errorf("dpop proof jwk parameter %q is not allowed", name)
			}
		}
		if jwk["kty"] != "AKP" || jwk["alg"] != Algorithm {
			return nil, "", "", errors.New("dpop proof jwk must be an AKP ML-DSA-87 key")
		}
		raw, err := base64.RawURLEncoding.DecodeString(jwk["pub"])
		if err != nil || len(raw) != mldsa.MLDSA87().PublicKeySize() ||
			base64.RawURLEncoding.EncodeToString(raw) != jwk["pub"] {
			return nil, "", "", errors.New("dpop proof jwk pub is malformed")
		}
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), raw)
		if err != nil {
			return nil, "", "", errors.New("dpop proof jwk pub is malformed")
		}
		thumbprint, err := (&jose.JSONWebKey{Key: pub, Algorithm: Algorithm}).Thumbprint(crypto.SHA512)
		if err != nil {
			return nil, "", "", fmt.Errorf("thumbprint dpop proof key: %w", err)
		}
		return pub, alg, base64.RawURLEncoding.EncodeToString(thumbprint), nil
	case ES256Algorithm:
		for name := range jwk {
			if !slices.Contains([]string{"kty", "crv", "x", "y", "use", "alg"}, name) {
				return nil, "", "", fmt.Errorf("dpop proof jwk parameter %q is not allowed", name)
			}
		}
		if jwk["kty"] != "EC" || jwk["crv"] != "P-256" || (jwk["alg"] != "" && jwk["alg"] != ES256Algorithm) {
			return nil, "", "", errors.New("dpop proof jwk must be an EC P-256 key")
		}
		xRaw, errX := base64.RawURLEncoding.DecodeString(jwk["x"])
		yRaw, errY := base64.RawURLEncoding.DecodeString(jwk["y"])
		if errX != nil || errY != nil || len(xRaw) != 32 || len(yRaw) != 32 ||
			base64.RawURLEncoding.EncodeToString(xRaw) != jwk["x"] ||
			base64.RawURLEncoding.EncodeToString(yRaw) != jwk["y"] {
			return nil, "", "", errors.New("dpop proof jwk coordinates are malformed")
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append([]byte{0x04}, append(xRaw, yRaw...)...))
		if err != nil {
			return nil, "", "", errors.New("dpop proof jwk point is not on P-256")
		}
		thumbprint, err := (&jose.JSONWebKey{Key: pub, Algorithm: ES256Algorithm}).Thumbprint(crypto.SHA512)
		if err != nil {
			return nil, "", "", fmt.Errorf("thumbprint dpop proof key: %w", err)
		}
		return pub, alg, base64.RawURLEncoding.EncodeToString(thumbprint), nil
	default:
		return nil, "", "", fmt.Errorf("dpop proof alg %q is not allowed", alg)
	}
}

type proofClaims struct {
	jti      string
	htm      string
	htu      string
	iat      time.Time
	exp      time.Time
	hasExp   bool
	nbf      time.Time
	hasNBF   bool
	cS512    string
	hasCS    bool
	athS512  string
	hasAth   bool
	nonce    string
	hasNonce bool
}

func parseProofClaims(payload []byte) (*proofClaims, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(payload, &raw); err != nil {
		return nil, fmt.Errorf("parse dpop proof claims: %w", err)
	}
	for name := range raw {
		if !slices.Contains([]string{"jti", "htm", "htu", "iat", "exp", "nbf", "c_s512", "nonce", "ath#S512"}, name) {
			return nil, fmt.Errorf("dpop proof claim %q is not allowed", name)
		}
	}
	c := &proofClaims{}
	for name, dst := range map[string]*string{"jti": &c.jti, "htm": &c.htm, "htu": &c.htu, "c_s512": &c.cS512, "nonce": &c.nonce, "ath#S512": &c.athS512} {
		if v, ok := raw[name]; ok {
			if err := json.Unmarshal(v, dst); err != nil {
				return nil, fmt.Errorf("dpop proof claim %q must be a string", name)
			}
		}
	}
	_, c.hasCS = raw["c_s512"]
	_, c.hasAth = raw["ath#S512"]
	_, c.hasNonce = raw["nonce"]
	if c.hasNonce && (c.nonce == "" || len(c.nonce) > maxJTICharCount) {
		return nil, errors.New("dpop proof nonce is empty or too long")
	}
	var iat int64
	if err := json.Unmarshal(raw["iat"], &iat); err != nil {
		return nil, errors.New("dpop proof iat must be an integer")
	}
	c.iat = time.Unix(iat, 0).UTC()
	// exp and nbf are optional, but when present they must be integer
	// NumericDates, never strings or fractional values.
	for name, dst := range map[string]*time.Time{"exp": &c.exp, "nbf": &c.nbf} {
		if v, ok := raw[name]; ok {
			var sec int64
			if err := json.Unmarshal(v, &sec); err != nil {
				return nil, fmt.Errorf("dpop proof claim %q must be an integer", name)
			}
			*dst = time.Unix(sec, 0).UTC()
		}
	}
	_, c.hasExp = raw["exp"]
	_, c.hasNBF = raw["nbf"]
	return c, nil
}

func (c *proofClaims) validate(exp Expectation, now time.Time, cfg fosite.DPoPConfig) error {
	if c.jti == "" || len(c.jti) > maxJTICharCount {
		return errors.New("dpop proof jti is missing or too long")
	}
	wantHTM := exp.HTM
	if wantHTM == "" {
		wantHTM = http.MethodPost
	}
	if c.htm != wantHTM {
		return errors.New("dpop proof htm does not match the request method")
	}
	if exp.AccessTokenHash == "" {
		if c.hasAth {
			return errors.New("dpop proof ath#S512 is not applicable for this request")
		}
	} else if !c.hasAth || subtle.ConstantTimeCompare([]byte(c.athS512), []byte(exp.AccessTokenHash)) != 1 {
		return errors.New("dpop proof ath#S512 does not match the access token")
	}
	if c.htu != exp.HTU {
		return errors.New("dpop proof htu does not match the endpoint URL")
	}
	if age := now.Sub(c.iat); age > cfg.ProofMaxAge || age < -cfg.ProofMaxSkew {
		return errors.New("dpop proof iat is outside the accepted window")
	}
	if c.hasNBF && c.nbf.After(now.Add(cfg.ProofMaxSkew)) {
		return errors.New("dpop proof nbf is in the future")
	}
	if c.hasExp {
		if !c.exp.After(now.Add(-cfg.ProofMaxSkew)) {
			return errors.New("dpop proof exp is in the past")
		}
		if c.exp.Sub(c.iat) > proofMaxLifetime {
			return errors.New("dpop proof exp is too far after iat")
		}
	}
	if !exp.RequireCodeHash {
		if c.hasCS {
			return errors.New("dpop proof c_s512 is not applicable for this request")
		}
		return nil
	}
	sum := sha512.Sum512([]byte(exp.Code))
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	if !c.hasCS || subtle.ConstantTimeCompare([]byte(c.cS512), []byte(want)) != 1 {
		return errors.New("dpop proof c_s512 does not match the code")
	}
	return nil
}

// MapProofError converts a VerifyProof error into the client-visible error.
// A wrong key is indistinguishable from an unknown code: same error, no
// hint, no debug, so redemption is not an oracle for the bound key or the
// code state. A missing or stale server nonce is use_dpop_nonce, issued
// only to the bound key. Malformed, missing, expired, replayed and
// mismatched proofs are invalid_dpop_proof and retryable with a fresh
// proof; the grant survives. Replay-store and nonce-secret failures fail
// closed as a server error.
func MapProofError(err error) error {
	switch {
	case errors.Is(err, ErrUseNonce):
		return errorsx.WithStack(fosite.ErrUseDPoPNonce)
	case errors.Is(err, ErrWrongKey):
		// The cause is for server-side logs only; it is not rendered.
		return errorsx.WithStack(fosite.ErrInvalidGrant.WithWrap(err))
	case errors.Is(err, ErrStorage):
		return errorsx.WithStack(fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	default:
		return errorsx.WithStack(fosite.ErrInvalidDPoPProof)
	}
}
