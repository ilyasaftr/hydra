// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package keysetpagination

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/x/aead"
)

func testKey(b byte) [32]byte {
	var k [32]byte
	for i := range k {
		k[i] = b
	}
	return k
}

func testToken() PageToken {
	id := uuid.Must(uuid.NewV4())
	return NewPageToken(
		Column{Name: "id", Order: OrderAscending, Value: id},
		Column{Name: "created_at", Order: OrderDescending, Value: time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)},
		Column{Name: "seq", Order: OrderAscending, Value: int64(42)},
	)
}

func TestPageTokenRoundTrip(t *testing.T) {
	keys := [][32]byte{testKey(1)}
	enc := testToken().Encrypt(keys)
	require.NotContains(t, enc, "internal error")

	dec, err := ParsePageToken(keys, enc)
	require.NoError(t, err)
	cols := dec.Columns()
	require.Len(t, cols, 3)
	assert.Equal(t, "id", cols[0].Name)
	assert.IsType(t, uuid.UUID{}, cols[0].Value)
	assert.Equal(t, "created_at", cols[1].Name)
	assert.Equal(t, int64(42), cols[2].Value)
}

// sealRaw seals payload exactly like encrypt does, minus any format
// versioning the caller does not add itself.
func sealRaw(t *testing.T, key [32]byte, payload []byte) string {
	t.Helper()
	a, err := aead.New(key)
	require.NoError(t, err)
	nonce := make([]byte, a.NonceSize())
	_, err = rand.Read(nonce)
	require.NoError(t, err)
	return base64.URLEncoding.EncodeToString(a.Seal(nonce, nonce, payload, []byte(pageTokenContext)))
}

func TestPageTokenRejectsUnversionedFormat(t *testing.T) {
	keys := [][32]byte{testKey(1)}
	// Pre-versioning format: bare JSON sealed with the same key and context.
	raw, err := json.Marshal(testToken())
	require.NoError(t, err)
	_, err = ParsePageToken(keys, sealRaw(t, keys[0], raw))
	require.ErrorIs(t, err, ErrInvalidPaginationToken())
}

func TestPageTokenRejectsUnknownVersion(t *testing.T) {
	keys := [][32]byte{testKey(1)}
	raw, err := json.Marshal(testToken())
	require.NoError(t, err)
	_, err = ParsePageToken(keys, sealRaw(t, keys[0], append([]byte{pageTokenVersion + 1}, raw...)))
	require.ErrorIs(t, err, ErrInvalidPaginationToken())
}

func TestPageTokenRejectsTamperedAndWrongSecret(t *testing.T) {
	keys := [][32]byte{testKey(1)}
	enc := testToken().Encrypt(keys)

	raw, err := base64.URLEncoding.DecodeString(enc)
	require.NoError(t, err)
	raw[len(raw)-1] ^= 0xff
	_, err = ParsePageToken(keys, base64.URLEncoding.EncodeToString(raw))
	require.ErrorIs(t, err, ErrInvalidPaginationToken())

	_, err = ParsePageToken([][32]byte{testKey(2)}, enc)
	require.ErrorIs(t, err, ErrInvalidPaginationToken())

	_, err = ParsePageToken(keys, "not-a-token")
	require.ErrorIs(t, err, ErrInvalidPaginationToken())
}

func TestPageTokenSecretRotation(t *testing.T) {
	oldKey, newKey := testKey(1), testKey(2)
	enc := testToken().Encrypt([][32]byte{oldKey})

	// After rotation the new key seals, the old key still opens.
	dec, err := ParsePageToken([][32]byte{newKey, oldKey}, enc)
	require.NoError(t, err)
	assert.Len(t, dec.Columns(), 3)

	// Once the old key is dropped its tokens are rejected.
	_, err = ParsePageToken([][32]byte{newKey}, enc)
	require.ErrorIs(t, err, ErrInvalidPaginationToken())
}
