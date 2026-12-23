// Copyright © 2022 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package x

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ory/x/hasherx"
	"github.com/ory/x/otelx"
)

type hasherConfig struct{}

func (hasherConfig) HasherPBKDF2Config(_ context.Context) *hasherx.PBKDF2Config {
	return &hasherx.PBKDF2Config{
		Algorithm:  "sha512",
		Iterations: 210000,
		SaltLength: 16,
		KeyLength:  64,
	}
}
func (hasherConfig) Tracer(_ context.Context) *otelx.Tracer { return otelx.NewNoop() }

func TestHasher(t *testing.T) {
	c := hasherConfig{}
	h := NewHasher(c, c)
	result, err := h.Hash(t.Context(), []byte("foobar"))
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(string(result), "$pbkdf2-sha512$"))
	require.NoError(t, h.Compare(t.Context(), result, []byte("foobar")))
	require.Error(t, h.Compare(t.Context(), result, []byte("wrong")))
	// Legacy bcrypt hashes are rejected.
	require.Error(t, h.Compare(context.Background(), []byte("$2a$10$lsrJjLPOUF7I75s3339R2uwqpjSlYGfhFyg7YsPtrSoITVy5UF3B2"), []byte("secret")))
}
