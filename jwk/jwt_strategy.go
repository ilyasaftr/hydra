// Copyright © 2022 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package jwk

import (
	"context"
	"net"

	"github.com/go-jose/go-jose/v4"
	"github.com/pkg/errors"

	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/hydra/v2/fosite/token/jwt"
	"github.com/ory/x/josex"
)

type (
	JWTSigner interface {
		GetPublicKeyID(ctx context.Context) (string, error)
		GetPublicKey(ctx context.Context) (jose.JSONWebKey, error)
		// GetSigningAlgorithms returns the algorithms of the
		// private keys in the set, newest key first, deduplicated.
		// Discovery advertises the intersection with the operator
		// allowlist, so an algorithm is only promised when a key
		// for it actually exists.
		GetSigningAlgorithms(ctx context.Context) ([]string, error)
		jwt.Signer
	}
	DefaultJWTSigner struct {
		*jwt.DefaultSigner
		r     InternalRegistry
		setID string
	}
	AccessTokenSignerProvider interface {
		AccessTokenJWTSigner() JWTSigner
	}
	OpenIDSignerProvider interface {
		OpenIDJWTSigner() JWTSigner
	}
)

func NewDefaultJWTSigner(r InternalRegistry, setID string) *DefaultJWTSigner {
	j := &DefaultJWTSigner{r: r, setID: setID, DefaultSigner: &jwt.DefaultSigner{}}
	j.DefaultSigner.GetPrivateKey = j.getPrivateKey
	return j
}

func (j *DefaultJWTSigner) getKeys(ctx context.Context) (private *jose.JSONWebKey, err error) {
	// A fresh signing set still auto-generates RS256, matching the
	// upstream key-creation default: relying parties that cannot
	// verify ML-DSA yet keep working until an operator rotates the
	// set by creating an ML-DSA-44 key in it (POST /admin/keys/{set}
	// with alg ML-DSA-44, or hydra create jwk --alg ML-DSA-44). The
	// newest private key signs (created_at DESC), and the old key
	// stays in the JWKS for verification until it is deleted.
	//
	// When the context pins a signing algorithm (the ID-token
	// relying-party readiness gate, userinfo, back-channel
	// logout), the newest private key with that algorithm signs
	// instead: rotation within an algorithm is still
	// newest-signs, and a set with no key for the pinned
	// algorithm fails closed rather than silently signing with a
	// different algorithm the relying party may not verify.
	if alg := jwt.SigningAlgorithmFromContext(ctx); alg != "" {
		private, err = j.getKeyForAlgorithm(ctx, alg)
	} else {
		private, err = GetOrGenerateKeys(ctx, j.r, j.setID, string(jose.RS256))
	}
	if err == nil {
		return private, nil
	}
	if jwt.SigningAlgorithmFromContext(ctx) != "" {
		// Already a fail-closed server error naming the pinned
		// algorithm; do not mask it with the generic hint below.
		return nil, err
	}

	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return nil, errors.WithStack(fosite.ErrServerError.
			WithWrap(err).
			WithHintf(`Could not load the signing keys for "%s" because the request was canceled or timed out. This usually indicates a database timeout, a temporarily unavailable database, or a canceled upstream request.`, j.setID))
	}

	var netError net.Error
	if errors.As(err, &netError) {
		return nil, errors.WithStack(fosite.ErrServerError.
			WithHintf(`Could not ensure that signing keys for "%s" exists. A network error occurred, see error for specific details.`, j.setID))
	}

	return nil, errors.WithStack(fosite.ErrServerError.
		WithWrap(err).
		WithHintf(`Could not ensure that signing keys for "%s" exists. If you are running against a persistent SQL database this is most likely because your "secrets.system" ("SECRETS_SYSTEM" environment variable) is not set or changed. When running with an SQL database backend you need to make sure that the secret is set and stays the same, unless when doing key rotation. This may also happen when you forget to run "hydra migrate sql up -e".`, j.setID))
}

func (j *DefaultJWTSigner) GetPublicKeyID(ctx context.Context) (string, error) {
	private, err := j.getKeys(ctx)
	if err != nil {
		return "", errors.WithStack(err)
	}
	return josex.ToPublicKey(private).KeyID, nil
}

func (j *DefaultJWTSigner) GetPublicKey(ctx context.Context) (jose.JSONWebKey, error) {
	private, err := j.getKeys(ctx)
	if err != nil {
		return jose.JSONWebKey{}, errors.WithStack(err)
	}
	return josex.ToPublicKey(private), nil
}

func (j *DefaultJWTSigner) getPrivateKey(ctx context.Context) (any, error) {
	return j.getKeys(ctx)
}

// getKeyForAlgorithm returns the newest private key in the set
// whose algorithm is alg. RS256 auto-generates when the set has no
// RS256 key yet, whether the set is empty or holds only other
// algorithms: RS256 is the fresh-install and OpenID Connect
// registration default, and the unpinned path above already
// auto-generates it, so a set seeded with (say) an ES256 key must
// not make every unadvertised client fail with a 500. The gate
// resolves and allowlists the algorithm before pinning it, so this
// never resurrects RS256 where the operator removed it from
// oauth2.id_token_signing.allowed_algorithms or set a different
// default_algorithm. Any other algorithm must be provisioned by
// the operator first, so a misconfigured allowlist cannot silently
// mint post-quantum keys.
func (j *DefaultJWTSigner) getKeyForAlgorithm(ctx context.Context, alg string) (*jose.JSONWebKey, error) {
	if alg == string(jose.RS256) {
		return GetOrGenerateKeyForAlgorithm(ctx, j.r, j.setID, alg)
	}
	keys, err := j.r.KeyManager().GetKeySet(ctx, j.setID)
	if err != nil {
		return nil, errors.WithStack(fosite.ErrServerError.WithHintf("No signing key for algorithm %q exists in set %q; create one before issuing tokens with that algorithm.", alg, j.setID))
	}
	// GetKeySet returns keys newest first (created_at DESC), so
	// the first match is the newest key for the algorithm.
	for i := range keys.Keys {
		if !keys.Keys[i].IsPublic() && keys.Keys[i].Algorithm == alg {
			return &keys.Keys[i], nil
		}
	}
	return nil, errors.WithStack(fosite.ErrServerError.WithHintf("No signing key for algorithm %q exists in set %q; create one before issuing tokens with that algorithm.", alg, j.setID))
}

func (j *DefaultJWTSigner) GetSigningAlgorithms(ctx context.Context) ([]string, error) {
	// Ensure the set exists (fresh installs auto-generate RS256)
	// so discovery never advertises an empty algorithm list.
	if _, err := j.getKeys(ctx); err != nil {
		return nil, err
	}
	keys, err := j.r.KeyManager().GetKeySet(ctx, j.setID)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	var algs []string
	for i := range keys.Keys {
		if keys.Keys[i].IsPublic() || keys.Keys[i].Algorithm == "" {
			continue
		}
		found := false
		for _, alg := range algs {
			if alg == keys.Keys[i].Algorithm {
				found = true
				break
			}
		}
		if !found {
			algs = append(algs, keys.Keys[i].Algorithm)
		}
	}
	return algs, nil
}
