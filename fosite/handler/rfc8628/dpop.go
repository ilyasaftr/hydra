// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package rfc8628

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/ory/x/errorsx"

	"github.com/ory/hydra/v2/fosite"
)

// This file implements a Klawu profile of RFC 9449 (DPoP) applied to the
// RFC 8628 device authorization grant. It is not an implementation of any
// IETF draft for DPoP in the device flow; the profile is:
//
//   - The client binds a device code to its key by sending dpop_jkt (the
//     RFC 7638 SHA-256 thumbprint of its public key) at device authorization
//     time. Clients listed in the required-clients configuration must do so;
//     other clients may opt in and are then bound just the same.
//   - Every poll of a bound device code must carry a fresh DPoP proof signed
//     by the bound key. In addition to the RFC 9449 proof checks, the proof
//     must contain c_s256, the base64url SHA-256 hash of the device_code as
//     presented, so a proof cannot be replayed against another code.
//   - Only ES256 proofs with an embedded public EC JWK are accepted, and no
//     server nonces are issued. The optional exp/nbf claims and JWK alg/use
//     members that common DPoP libraries emit are tolerated and validated;
//     everything else outside the allowlists is still rejected.
//
// A stolen device code is therefore useless without the bound private key,
// and the authorization state (pending, denied, expired) is only disclosed
// to a poll that proves possession of that key.

const (
	// dpopHeader is the HTTP header carrying the DPoP proof (RFC 9449 §4).
	dpopHeader = "DPoP"

	// maxProofSize bounds proof parsing work per request.
	maxProofSize = 8 << 10

	// Proof iat acceptance window: at most 60s old, at most 30s in the future.
	proofMaxAge  = 60 * time.Second
	proofMaxSkew = 30 * time.Second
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
	deviceAuthPath = "/oauth2/device/auth"
	tokenPath      = "/oauth2/token"
)

// errDPoPWrongKey marks a proof that is well-formed and validly signed, but
// by a key other than the one the device code is bound to. Callers must map
// it to a generic invalid_grant, identical to an unknown device code, so
// polling cannot be used as an oracle for the bound key or code state.
var errDPoPWrongKey = errors.New("dpop proof key does not match the bound key")

// errDPoPReplay marks a proof whose jti was already consumed.
var errDPoPReplay = errors.New("dpop proof jti already used")

// errDPoPStorage marks a replay-store failure. Verification fails closed:
// no state is disclosed and no token is issued.
var errDPoPStorage = errors.New("dpop proof replay store failure")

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

// requiredClients returns the configured clients that must bind device codes
// to a DPoP key, or nil if the config does not provide the setting.
func requiredClients(ctx context.Context, config any) []string {
	if p, ok := config.(fosite.DeviceDPoPRequiredClientsProvider); ok {
		return p.GetDeviceDPoPRequiredClients(ctx)
	}
	return nil
}

// issuerEndpoint derives the public endpoint URL for path from the configured
// issuer URL. It returns "" if no usable issuer is configured, in which case
// proof verification fails closed.
func issuerEndpoint(ctx context.Context, config any, path string) string {
	p, ok := config.(fosite.AccessTokenIssuerProvider)
	if !ok {
		return ""
	}
	issuer := strings.TrimSuffix(p.GetAccessTokenIssuer(ctx), "/")
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	return issuer + path
}

// validJKT reports whether s is a well-formed RFC 7638 SHA-256 thumbprint:
// 43 base64url characters decoding to 32 bytes, in canonical encoding.
func validJKT(s string) bool {
	if len(s) != 43 {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(b) == sha256.Size &&
		base64.RawURLEncoding.EncodeToString(b) == s
}

// proofExpectation describes what a DPoP proof must prove.
type proofExpectation struct {
	// htu is the exact public endpoint URL the proof must be made for.
	htu string
	// boundJKT is the thumbprint the proof key must match.
	boundJKT string
	// deviceCode, when non-empty, must be hashed into the c_s256 claim.
	// It is empty at device authorization time, where no code exists yet and
	// c_s256 must be absent.
	deviceCode string
}

// verifyProof checks the single DPoP header value against exp and, on
// success, atomically consumes the proof jti so the proof cannot be
// replayed, including on a later poll that returns authorization_pending.
//
// Error mapping is the caller's job: errDPoPWrongKey must become a generic
// invalid_grant, errDPoPReplay and malformed proofs invalid_dpop_proof, and
// any other error (replay-store failure) must fail closed.
func verifyProof(ctx context.Context, storage any, headers []string, exp proofExpectation, now time.Time) error {
	if len(headers) != 1 {
		return fmt.Errorf("expected exactly one DPoP header, got %d", len(headers))
	}
	proof := headers[0]
	if len(proof) == 0 || len(proof) > maxProofSize {
		return errors.New("dpop proof has an invalid size")
	}
	if exp.htu == "" {
		return errors.New("no issuer URL configured to verify dpop htu against")
	}

	pub, thumbprint, err := proofKey(proof)
	if err != nil {
		return err
	}

	// Verify the signature with go-jose, restricted to ES256, and read the
	// claims from the verified payload only.
	jws, err := jose.ParseSignedCompact(proof, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return fmt.Errorf("parse dpop proof: %w", err)
	}
	payload, err := jws.Verify(pub)
	if err != nil {
		return fmt.Errorf("verify dpop proof signature: %w", err)
	}

	claims, err := parseProofClaims(payload)
	if err != nil {
		return err
	}
	if err := claims.validate(exp, now); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(thumbprint), []byte(exp.boundJKT)) != 1 {
		return errDPoPWrongKey
	}

	blacklist, ok := blacklistFromStorage(storage)
	if !ok {
		return fmt.Errorf("%w: storage does not provide a jti blacklist", errDPoPStorage)
	}
	// Namespaced by thumbprint so one key cannot burn another key's jtis.
	key := "dpop:" + thumbprint + ":" + claims.jti
	if err := blacklist.SetClientAssertionJWT(ctx, key, claims.iat.Add(proofBlacklist)); err != nil {
		if errors.Is(err, fosite.ErrJTIKnown) {
			return errDPoPReplay
		}
		return fmt.Errorf("%w: consume dpop proof jti: %w", errDPoPStorage, err)
	}
	return nil
}

// proofKey validates the JOSE header and returns the embedded public key and
// its RFC 7638 thumbprint. Only typ, alg and jwk header parameters are
// allowed, and the JWK must be a public P-256 EC key with no private
// parameters (RFC 9449 §4.2). The optional JWK alg and use members that
// common DPoP libraries emit are tolerated only as ES256 and sig; kid, crit
// and any other extra parameter are still rejected.
func proofKey(proof string) (*ecdsa.PublicKey, string, error) {
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return nil, "", errors.New("dpop proof is not a compact JWS")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, "", fmt.Errorf("decode dpop proof header: %w", err)
	}
	var header map[string]json.RawMessage
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, "", fmt.Errorf("parse dpop proof header: %w", err)
	}
	for name := range header {
		if !slices.Contains([]string{"typ", "alg", "jwk"}, name) {
			return nil, "", fmt.Errorf("dpop proof header parameter %q is not allowed", name)
		}
	}
	var typ, alg string
	if err := json.Unmarshal(header["typ"], &typ); err != nil || typ != "dpop+jwt" {
		return nil, "", errors.New("dpop proof typ must be dpop+jwt")
	}
	if err := json.Unmarshal(header["alg"], &alg); err != nil || alg != string(jose.ES256) {
		return nil, "", errors.New("dpop proof alg must be ES256")
	}
	var jwk map[string]string
	if err := json.Unmarshal(header["jwk"], &jwk); err != nil {
		return nil, "", fmt.Errorf("parse dpop proof jwk: %w", err)
	}
	for name := range jwk {
		if !slices.Contains([]string{"kty", "crv", "x", "y", "alg", "use"}, name) {
			return nil, "", fmt.Errorf("dpop proof jwk parameter %q is not allowed", name)
		}
	}
	if jwkAlg, ok := jwk["alg"]; ok && jwkAlg != string(jose.ES256) {
		return nil, "", errors.New("dpop proof jwk alg must be ES256")
	}
	if use, ok := jwk["use"]; ok && use != "sig" {
		return nil, "", errors.New("dpop proof jwk use must be sig")
	}
	if jwk["kty"] != "EC" || jwk["crv"] != "P-256" {
		return nil, "", errors.New("dpop proof jwk must be an EC P-256 key")
	}
	x, err := decodeCoordinate(jwk["x"])
	if err != nil {
		return nil, "", err
	}
	y, err := decodeCoordinate(jwk["y"])
	if err != nil {
		return nil, "", err
	}
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
	if !elliptic.P256().IsOnCurve(x, y) {
		return nil, "", errors.New("dpop proof jwk is not on the P-256 curve")
	}
	thumbprint, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, "", fmt.Errorf("thumbprint dpop proof key: %w", err)
	}
	return pub, base64.RawURLEncoding.EncodeToString(thumbprint), nil
}

func decodeCoordinate(s string) (*big.Int, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != 32 || base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, errors.New("dpop proof jwk coordinate is malformed")
	}
	return new(big.Int).SetBytes(b), nil
}

type proofClaims struct {
	jti    string
	htm    string
	htu    string
	iat    time.Time
	exp    time.Time
	hasExp bool
	nbf    time.Time
	hasNBF bool
	cS256  string
	hasCS  bool
}

func parseProofClaims(payload []byte) (*proofClaims, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(payload, &raw); err != nil {
		return nil, fmt.Errorf("parse dpop proof claims: %w", err)
	}
	for name := range raw {
		if !slices.Contains([]string{"jti", "htm", "htu", "iat", "exp", "nbf", "c_s256"}, name) {
			return nil, fmt.Errorf("dpop proof claim %q is not allowed", name)
		}
	}
	c := &proofClaims{}
	for name, dst := range map[string]*string{"jti": &c.jti, "htm": &c.htm, "htu": &c.htu, "c_s256": &c.cS256} {
		if v, ok := raw[name]; ok {
			if err := json.Unmarshal(v, dst); err != nil {
				return nil, fmt.Errorf("dpop proof claim %q must be a string", name)
			}
		}
	}
	_, c.hasCS = raw["c_s256"]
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

func (c *proofClaims) validate(exp proofExpectation, now time.Time) error {
	if c.jti == "" || len(c.jti) > maxJTICharCount {
		return errors.New("dpop proof jti is missing or too long")
	}
	if c.htm != http.MethodPost {
		return errors.New("dpop proof htm must be POST")
	}
	if c.htu != exp.htu {
		return errors.New("dpop proof htu does not match the endpoint URL")
	}
	if age := now.Sub(c.iat); age > proofMaxAge || age < -proofMaxSkew {
		return errors.New("dpop proof iat is outside the accepted window")
	}
	if c.hasNBF && c.nbf.After(now.Add(proofMaxSkew)) {
		return errors.New("dpop proof nbf is in the future")
	}
	if c.hasExp {
		if !c.exp.After(now.Add(-proofMaxSkew)) {
			return errors.New("dpop proof exp is in the past")
		}
		if c.exp.Sub(c.iat) > proofMaxLifetime {
			return errors.New("dpop proof exp is too far after iat")
		}
	}
	if exp.deviceCode == "" {
		if c.hasCS {
			return errors.New("dpop proof c_s256 is not applicable at device authorization")
		}
		return nil
	}
	sum := sha256.Sum256([]byte(exp.deviceCode))
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	if !c.hasCS || subtle.ConstantTimeCompare([]byte(c.cS256), []byte(want)) != 1 {
		return errors.New("dpop proof c_s256 does not match the device code")
	}
	return nil
}

// mapProofError converts a verifyProof error into the client-visible error.
// A wrong key is indistinguishable from an unknown device code: same error,
// no hint, no debug, so polling is not an oracle for the bound key or the
// code state. Malformed, missing, expired, replayed and mismatched proofs
// are invalid_dpop_proof and retryable with a fresh proof; the grant
// survives. Replay-store failures fail closed as a server error.
func mapProofError(err error) error {
	switch {
	case errors.Is(err, errDPoPWrongKey):
		// The cause is for server-side logs only; it is not rendered.
		return errorsx.WithStack(fosite.ErrInvalidGrant.WithWrap(err))
	case errors.Is(err, errDPoPStorage):
		return errorsx.WithStack(fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	default:
		return errorsx.WithStack(fosite.ErrInvalidDPoPProof)
	}
}
