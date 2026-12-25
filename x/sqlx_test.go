// Copyright © 2022 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package x

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An empty stored JWKS is "no jwks": Scan must leave the embedded
// set nil so it marshals back to {} (not {"keys":null}) and does
// not count as jwks being set alongside jwks_uri.
func TestJoseJSONWebKeySetScanEmpty(t *testing.T) {
	for _, stored := range []string{"{}", `{"keys":null}`, `{"keys":[]}`} {
		var set JoseJSONWebKeySet
		require.NoError(t, set.Scan(stored), stored)
		assert.Nil(t, set.JSONWebKeySet, stored)
		out, err := json.Marshal(&set)
		require.NoError(t, err)
		assert.Equal(t, "{}", string(out), stored)
	}

	var set JoseJSONWebKeySet
	require.NoError(t, set.Scan(`{"keys":[{"kty":"oct","kid":"a","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}`))
	require.NotNil(t, set.JSONWebKeySet)
	assert.Len(t, set.Keys, 1)
}
