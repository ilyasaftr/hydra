// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStrictJWKCheck(t *testing.T) {
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	assert.Error(t, strictJWKCheck(jose.JSONWebKey{Key: &small.PublicKey}))
	assert.Error(t, strictJWKCheck(jose.JSONWebKey{Key: []byte("short")}))
	assert.NoError(t, strictJWKCheck(jose.JSONWebKey{Key: make([]byte, 32)}))
}
