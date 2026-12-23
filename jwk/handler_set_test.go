// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package jwk_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/ory/x/httprouterx"
	"github.com/ory/x/urlx"

	"github.com/ory/hydra/v2/internal/testhelpers"
	"github.com/ory/hydra/v2/jwk"
)

func TestHandlerGetKeySetReportsSetPerKey(t *testing.T) {
	reg := testhelpers.NewRegistryMemory(t)
	router := httprouterx.NewRouterAdminWithPrefix()
	jwk.NewHandler(reg).SetAdminRoutes(router)
	ts := httptest.NewServer(router)
	t.Cleanup(ts.Close)

	set, err := jwk.GenerateJWK(jose.MLDSA87, "test-kid-1", "sig")
	require.NoError(t, err)
	require.NoError(t, reg.KeyManager().AddKeySet(context.Background(), "my-set", set))

	for _, path := range []string{"/admin/keys/my-set", "/admin/keys/my-set/test-kid-1"} {
		res, err := testhelpers.NewTestClient(t).Get(urlx.MustJoin(ts.URL, path))
		require.NoError(t, err)
		body, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		require.NoError(t, res.Body.Close())
		require.Equal(t, 200, res.StatusCode, string(body))

		var decoded struct {
			Keys []map[string]json.RawMessage `json:"keys"`
		}
		require.NoError(t, json.Unmarshal(body, &decoded))
		require.Len(t, decoded.Keys, 1, string(body))
		assert.Equal(t, "my-set", gjson.Get(string(body), "keys.0.set").String())
		assert.Equal(t, "test-kid-1", gjson.Get(string(body), "keys.0.kid").String())
	}
}
