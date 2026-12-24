// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package fosite

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPBKDF2Hasher(t *testing.T) {
	hasher := &PBKDF2Hasher{}
	hash, err := hasher.Hash(context.TODO(), []byte("hello world"))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(hash), "$pbkdf2-sha512$i=210000,l=64$"))
	assert.NoError(t, hasher.Compare(context.TODO(), hash, []byte("hello world")))
	assert.Error(t, hasher.Compare(context.TODO(), hash, []byte("wrong")))
	// Legacy bcrypt hashes are rejected, not verified.
	assert.Error(t, hasher.Compare(context.TODO(), []byte("$2a$10$lsrJjLPOUF7I75s3339R2uwqpjSlYGfhFyg7YsPtrSoITVy5UF3B2"), []byte("secret")))
}
