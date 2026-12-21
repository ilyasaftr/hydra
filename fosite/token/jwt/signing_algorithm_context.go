// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package jwt

import "context"

type signingAlgorithmContextKey struct{}

// WithSigningAlgorithm pins the JWS algorithm the signer must use
// for tokens generated with this context. Signers backed by a key
// set select the newest private key with this algorithm and fail
// closed when the set has none, instead of silently signing with
// a different algorithm. Without it, the newest key overall signs
// (the historical key-rotation behavior).
func WithSigningAlgorithm(ctx context.Context, alg string) context.Context {
	if alg == "" {
		return ctx
	}
	return context.WithValue(ctx, signingAlgorithmContextKey{}, alg)
}

// SigningAlgorithmFromContext returns the algorithm pinned by
// WithSigningAlgorithm, or "" when none was pinned.
func SigningAlgorithmFromContext(ctx context.Context) string {
	alg, _ := ctx.Value(signingAlgorithmContextKey{}).(string)
	return alg
}
