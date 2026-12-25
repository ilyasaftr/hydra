// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package jwk

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/hydra/v2/aead"
	"github.com/ory/hydra/v2/driver/config"
	"github.com/ory/x/configx"
	"github.com/ory/x/logrusx"
)

func TestToJWKSKipsBadRows(t *testing.T) {
	ctx := context.Background()
	provider := config.MustNew(t, logrusx.New("", ""), configx.WithValue("secrets.system", []string{"test-secret-test-secret-test"}))
	cipher := aead.NewAESGCM(provider)
	good, err := cipher.Encrypt(ctx, []byte(`{"kty":"oct","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","kid":"good"}`), nil)
	require.NoError(t, err)
	rows := SQLDataRows{
		{KID: "bad", Key: "not-encrypted"},
		{KID: "good", Key: good},
	}
	keys, err := rows.ToJWK(ctx, cipher)
	require.NoError(t, err)
	require.Len(t, keys.Keys, 1)
	assert.Equal(t, "good", keys.Keys[0].KeyID)

	_, err = SQLDataRows{{KID: "bad", Key: "not-encrypted"}}.ToJWK(ctx, cipher)
	assert.Error(t, err)
}
