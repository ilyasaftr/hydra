// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

// Package jwt is able to generate and validate json web tokens.
// Follows https://tools.ietf.org/html/draft-ietf-oauth-json-web-token-32

package jwt

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"strings"

	"github.com/go-jose/go-jose/v4"

	"github.com/ory/x/errorsx"

	"github.com/pkg/errors"
)

type Signer interface {
	Generate(ctx context.Context, claims MapClaims, header Mapper) (string, string, error)
	Validate(ctx context.Context, token string) (string, error)
	Hash(ctx context.Context, in []byte) ([]byte, error)
	Decode(ctx context.Context, token string) (*Token, error)
	GetSignature(ctx context.Context, token string) (string, error)
	GetSigningMethodLength(ctx context.Context) int
}

var SHA512HashSize = crypto.SHA512.Size()

type GetPrivateKeyFunc func(ctx context.Context) (interface{}, error)

// DefaultSigner is responsible for generating and validating JWT challenges
type DefaultSigner struct {
	GetPrivateKey GetPrivateKeyFunc
	// GetKeySet, when set, returns every key in the signing set so
	// Validate/Decode can verify by kid across rotation instead of
	// only with the newest key.
	GetKeySet func(ctx context.Context) (*jose.JSONWebKeySet, error)
}

// verificationKeys returns candidate public keys for token: the
// kid-matched key first when a key set is available, then the rest.
func (j *DefaultSigner) verificationKeys(ctx context.Context, token string) ([]any, error) {
	if j.GetKeySet != nil {
		set, err := j.GetKeySet(ctx)
		if err == nil && set != nil && len(set.Keys) > 0 {
			kid := tokenKID(token)
			var matched, rest []any
			for i := range set.Keys {
				pub := publicKeyOf(set.Keys[i])
				if pub == nil {
					continue
				}
				if kid != "" && set.Keys[i].KeyID == kid {
					matched = append(matched, pub)
				} else {
					rest = append(rest, pub)
				}
			}
			if len(matched) > 0 {
				return matched, nil
			}
			if len(rest) > 0 {
				return rest, nil
			}
		}
	}
	key, err := j.GetPrivateKey(ctx)
	if err != nil {
		return nil, err
	}
	if t, ok := key.(*jose.JSONWebKey); ok {
		key = t.Key
	}
	if pub := publicKeyOf(jose.JSONWebKey{Key: key}); pub != nil {
		return []any{pub}, nil
	}
	return nil, errors.New("Unable to validate token. Invalid PrivateKey type")
}

func publicKeyOf(key jose.JSONWebKey) any {
	switch t := key.Key.(type) {
	case *mldsa.PrivateKey:
		return t.PublicKey()
	case *mldsa.PublicKey:
		return t
	case jose.OpaqueSigner:
		return t.Public().Key
	}
	return nil
}

func tokenKID(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return ""
	}
	var parsed struct {
		KID string `json:"kid"`
	}
	if err := json.Unmarshal(header, &parsed); err != nil {
		return ""
	}
	return parsed.KID
}

// Generate generates a new authorize code or returns an error. set secret
func (j *DefaultSigner) Generate(ctx context.Context, claims MapClaims, header Mapper) (string, string, error) {
	key, err := j.GetPrivateKey(ctx)
	if err != nil {
		return "", "", err
	}

	if pinned := SigningAlgorithmFromContext(ctx); pinned != "" {
		if jwk, ok := key.(*jose.JSONWebKey); ok && jwk.Algorithm != pinned {
			return "", "", errors.Errorf("signing key algorithm %q does not match the pinned signing algorithm %q", jwk.Algorithm, pinned)
		}
		if jwk, ok := key.(jose.JSONWebKey); ok && jwk.Algorithm != pinned {
			return "", "", errors.Errorf("signing key algorithm %q does not match the pinned signing algorithm %q", jwk.Algorithm, pinned)
		}
	}

	if jwk, ok := key.(*jose.JSONWebKey); ok {
		if jwk.Algorithm != string(jose.MLDSA87) {
			return "", "", errors.Errorf("signing key algorithm %q is not supported; only ML-DSA-87", jwk.Algorithm)
		}
		return generateToken(claims, withKeyID(header, jwk.KeyID), jose.MLDSA87, jwk)
	}
	if jwk, ok := key.(jose.JSONWebKey); ok {
		if jwk.Algorithm != string(jose.MLDSA87) {
			return "", "", errors.Errorf("signing key algorithm %q is not supported; only ML-DSA-87", jwk.Algorithm)
		}
		return generateToken(claims, withKeyID(header, jwk.KeyID), jose.MLDSA87, jwk)
	}
	switch t := key.(type) {
	case *mldsa.PrivateKey:
		if t.PublicKey().Parameters() != mldsa.MLDSA87() {
			return "", "", errors.New("signing key is not ML-DSA-87")
		}
		return generateToken(claims, header, jose.MLDSA87, t)
	case jose.OpaqueSigner:
		if _, ok := t.Public().Key.(*mldsa.PublicKey); !ok {
			return "", "", errors.Errorf("unsupported opaque signer key type: %T", t.Public().Key)
		}
		for _, alg := range t.Algs() {
			if alg != jose.MLDSA87 {
				return "", "", errors.Errorf("opaque signer algorithm %q is not supported; only ML-DSA-87", alg)
			}
		}
		return generateToken(claims, header, jose.MLDSA87, t)
	default:
		return "", "", errors.Errorf("unsupported private key type: %T", t)
	}
}

// Validate validates a token and returns its signature or an error if the token is not valid.
func (j *DefaultSigner) Validate(ctx context.Context, token string) (string, error) {
	keys, err := j.verificationKeys(ctx, token)
	if err != nil {
		return "", err
	}
	var lastErr error
	for _, key := range keys {
		sig, err := validateToken(token, key)
		if err == nil {
			return sig, nil
		}
		lastErr = err
	}
	return "", lastErr
}

// Decode will decode a JWT token
func (j *DefaultSigner) Decode(ctx context.Context, token string) (*Token, error) {
	keys, err := j.verificationKeys(ctx, token)
	if err != nil {
		return nil, err
	}
	var lastErr error
	var expired *Token
	var expiredErr error
	for _, key := range keys {
		decoded, err := decodeToken(token, key)
		if err == nil {
			return decoded, nil
		}
		// Preserve the pre-kid-aware contract: a token that fails
		// only expiry validation is returned with the error so
		// callers (id_token_hint handling) can still read its
		// claims. Signature failures never return a token.
		if ve := new(ValidationError); errors.As(err, &ve) && ve.Errors == ValidationErrorExpired && decoded != nil {
			expired, expiredErr = decoded, err
		}
		lastErr = err
	}
	if expired != nil {
		return expired, expiredErr
	}
	return nil, lastErr
}

// GetSignature will return the signature of a token
func (j *DefaultSigner) GetSignature(ctx context.Context, token string) (string, error) {
	return getTokenSignature(token)
}

// Hash will return a given hash based on the byte input or an error upon fail
func (j *DefaultSigner) Hash(ctx context.Context, in []byte) ([]byte, error) {
	return hashSHA512(in)
}

// GetSigningMethodLength will return the length of the signing method
func (j *DefaultSigner) GetSigningMethodLength(ctx context.Context) int {
	return SHA512HashSize
}

// withKeyID returns a header whose kid is the signing key's ID.
// The signing key is authoritative: a kid preset by an earlier
// step (for example the newest key at consent time) must not
// survive onto a token signed by a different key after rotation
// or per-client algorithm selection, or relying parties look up
// the wrong key in the JWKS.
func withKeyID(header Mapper, kid string) Mapper {
	if kid == "" || header == nil {
		return header
	}
	merged := &Headers{Extra: map[string]interface{}{}}
	for k, v := range header.ToMap() {
		merged.Extra[k] = v
	}
	merged.Extra["kid"] = kid
	return merged
}

func generateToken(claims MapClaims, header Mapper, signingMethod jose.SignatureAlgorithm, privateKey interface{}) (rawToken string, sig string, err error) {
	if header == nil || claims == nil {
		err = errors.New("either claims or header is nil")
		return
	}

	token := NewWithClaims(signingMethod, claims)
	token.Header = assign(token.Header, header.ToMap())

	rawToken, err = token.SignedString(privateKey)
	if err != nil {
		return
	}

	sig, err = getTokenSignature(rawToken)
	return
}

func decodeToken(token string, verificationKey interface{}) (*Token, error) {
	keyFunc := func(*Token) (interface{}, error) { return verificationKey, nil }
	return ParseWithClaims(token, MapClaims{}, keyFunc)
}

func validateToken(tokenStr string, verificationKey interface{}) (string, error) {
	_, err := decodeToken(tokenStr, verificationKey)
	if err != nil {
		return "", err
	}
	return getTokenSignature(tokenStr)
}

func getTokenSignature(token string) (string, error) {
	split := strings.Split(token, ".")
	if len(split) != 3 {
		return "", errors.New("header, body and signature must all be set")
	}
	return split[2], nil
}

func hashSHA512(in []byte) ([]byte, error) {
	hash := sha512.New()
	_, err := hash.Write(in)
	if err != nil {
		return []byte{}, errorsx.WithStack(err)
	}
	return hash.Sum([]byte{}), nil
}

func assign(a, b map[string]interface{}) map[string]interface{} {
	for k, w := range b {
		if _, ok := a[k]; ok {
			continue
		}
		a[k] = w
	}
	return a
}
