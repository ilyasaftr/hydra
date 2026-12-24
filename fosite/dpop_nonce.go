// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package fosite

import (
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Server-issued DPoP nonces (RFC 9449 section 8) for the token
// endpoint, used when oauth2.dpop.replay_protection is "nonce".
//
// A nonce is stateless and reusable: it carries its issue time and an
// HMAC-SHA-512 over the issue time and the token endpoint URL, keyed
// by a key derived from the system secret. Any replica that shares
// the system secret can verify it, no store is involved, and parallel
// requests from one client may all present the same nonce until it
// ages out (oauth2.dpop.nonce_lifetime, 2 minutes by default). Replay
// of an individual proof is still stopped by consuming its jti,
// namespaced by the proof key thumbprint; the nonce only proves the
// proof was minted after a recent server response, which bounds
// pre-minted proof stockpiles to the nonce lifetime.
//
// Binding the MAC to the endpoint URL keeps a nonce issued for the
// token endpoint from being presented at another endpoint. The nonce
// is deliberately not bound to a client or key: it is issued in
// response headers before the server knows which key will retry, and
// possession of a nonce alone grants nothing without the bound
// private key, a fresh proof, and a fresh jti.

const (
	// DPoPNonceHeader is the response header carrying a server-issued
	// DPoP nonce (RFC 9449 section 8).
	DPoPNonceHeader = "DPoP-Nonce"

	// DPoPTokenEndpointPath is the token endpoint path relative to
	// the issuer URL. DPoP proof htu values and nonce MACs are bound
	// to issuer + this path, never to the request Host header.
	DPoPTokenEndpointPath = "/oauth2/token"

	dpopNonceVersion  = "v2"
	dpopNonceKeyLabel = "klawu-hydra-dpop-nonce-key-v2"
	dpopNonceLabel    = "klawu-hydra-dpop-nonce-v2"
)

// MintDPoPNonce issues a nonce for htu at time now, keyed from secret
// (the hashed system secret; see DPoPNonceSecrets).
func MintDPoPNonce(secret []byte, htu string, now time.Time) string {
	issued := strconv.FormatInt(now.Unix(), 10)
	mac := dpopNonceMAC(secret, htu, issued)
	return dpopNonceVersion + "." + issued + "." + base64.RawURLEncoding.EncodeToString(mac)
}

// VerifyDPoPNonce reports whether nonce is a well-formed nonce for
// htu, MACed under one of secrets, issued at most lifetime ago and
// not more than skew in the future. Rotated system secrets are
// accepted so a secret rotation does not invalidate live nonces.
func VerifyDPoPNonce(secrets [][]byte, nonce, htu string, now time.Time, lifetime, skew time.Duration) bool {
	parts := strings.Split(nonce, ".")
	if len(parts) != 3 || parts[0] != dpopNonceVersion {
		return false
	}
	issued, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || issued <= 0 || strconv.FormatInt(issued, 10) != parts[1] {
		return false
	}
	age := now.Unix() - issued
	if age < -int64(skew/time.Second) || age > int64(lifetime/time.Second) {
		return false
	}
	presented, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(presented) != sha512.Size ||
		base64.RawURLEncoding.EncodeToString(presented) != parts[2] {
		return false
	}
	for _, secret := range secrets {
		if len(secret) == 0 {
			continue
		}
		if hmac.Equal(presented, dpopNonceMAC(secret, htu, parts[1])) {
			return true
		}
	}
	return false
}

func dpopNonceMAC(secret []byte, htu, issued string) []byte {
	keyMAC := hmac.New(sha512.New, secret)
	keyMAC.Write([]byte(dpopNonceKeyLabel))
	mac := hmac.New(sha512.New, keyMAC.Sum(nil))
	mac.Write([]byte(dpopNonceLabel))
	mac.Write([]byte{0})
	mac.Write([]byte(htu))
	mac.Write([]byte{0})
	mac.Write([]byte(issued))
	return mac.Sum(nil)
}

// DPoPNonceSecrets returns the secrets nonces are minted and verified
// with: the global (system) secret first, then any rotated secrets.
// It fails when the config provides no usable secret, so nonce mode
// fails closed instead of issuing unverifiable challenges.
func DPoPNonceSecrets(ctx context.Context, config any) ([][]byte, error) {
	provider, ok := config.(GlobalSecretProvider)
	if !ok {
		return nil, errors.New("dpop nonce mode requires a global secret provider")
	}
	secret, err := provider.GetGlobalSecret(ctx)
	if err != nil {
		return nil, err
	}
	if len(secret) == 0 {
		return nil, errors.New("dpop nonce mode requires a non-empty global secret")
	}
	secrets := [][]byte{secret}
	if rotated, ok := config.(RotatedGlobalSecretsProvider); ok {
		old, err := rotated.GetRotatedGlobalSecrets(ctx)
		if err != nil {
			return nil, err
		}
		secrets = append(secrets, old...)
	}
	return secrets, nil
}

// DPoPEndpointURL derives the public endpoint URL for path from the
// configured issuer URL. It returns "" if no usable issuer is
// configured, in which case proof and nonce verification fail closed.
// The htu is checked against this URL, never against the request
// Host header, so a proof cannot be minted for a spoofed host.
func DPoPEndpointURL(ctx context.Context, config any, path string) string {
	p, ok := config.(AccessTokenIssuerProvider)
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

// setDPoPNonceHeader mints a fresh token-endpoint nonce into the
// response when replay protection is in nonce mode. Token endpoint
// responses carry one proactively (success, authorization_pending,
// and errors alike) so a polling client always holds a fresh nonce
// and only pays the use_dpop_nonce round trip when it starts without
// one or lets it expire. In jti mode, or when no secret or issuer is
// configured, no header is set; verification of a presented nonce
// still fails closed in that case.
func (f *Fosite) setDPoPNonceHeader(ctx context.Context, rw http.ResponseWriter) {
	provider, ok := f.Config.(DPoPConfigProvider)
	if !ok {
		return
	}
	cfg := provider.GetDPoPConfig(ctx)
	if !cfg.Enabled || cfg.ReplayProtection != "nonce" {
		return
	}
	secrets, err := DPoPNonceSecrets(ctx, f.Config)
	if err != nil {
		return
	}
	htu := DPoPEndpointURL(ctx, f.Config, DPoPTokenEndpointPath)
	if htu == "" {
		return
	}
	rw.Header().Set(DPoPNonceHeader, MintDPoPNonce(secrets[0], htu, time.Now().UTC()))
}
