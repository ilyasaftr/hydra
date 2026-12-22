// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package client_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/urfave/negroni"

	"github.com/ory/x/httprouterx"

	"github.com/ory/hydra/v2/client"
	"github.com/ory/hydra/v2/driver/config"
	"github.com/ory/hydra/v2/internal/testhelpers"
)

func TestHandlerPartialPatchQueryFormAndRotation(t *testing.T) {
	ctx := context.Background()
	reg := testhelpers.NewRegistryMemory(t)
	h := client.NewHandler(reg)

	n := negroni.New()
	n.UseFunc(httprouterx.TrimTrailingSlashNegroni)
	n.UseFunc(httprouterx.NoCacheNegroni)
	n.UseFunc(httprouterx.AddAdminPrefixIfNotPresentNegroni)
	router := httprouterx.NewRouterAdminWithPrefix()
	h.SetAdminRoutes(router)
	n.UseHandler(router)
	ts := httptest.NewServer(n)
	t.Cleanup(ts.Close)
	reg.Config().MustSet(ctx, config.KeyAdminURL, ts.URL)

	do := func(t *testing.T, method, path string, body string) (string, int) {
		t.Helper()
		var r io.Reader
		if body != "" {
			r = bytes.NewBufferString(body)
		}
		req, err := http.NewRequest(method, ts.URL+path, r)
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		res, err := testhelpers.NewTestClient(t).Do(req)
		require.NoError(t, err)
		defer func() { _ = res.Body.Close() }()
		out, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		return string(out), res.StatusCode
	}

	urlID := "https://app.example.com/client.json"
	create, _ := json.Marshal(map[string]any{
		"client_id":                  urlID,
		"client_name":                "before",
		"client_secret":              "initial-secret-value",
		"redirect_uris":              []string{"https://app.example.com/cb"},
		"grant_types":                []string{"client_credentials"},
		"response_types":             []string{"token"},
		"scope":                      "openid",
		"token_endpoint_auth_method": "client_secret_basic",
	})
	body, status := do(t, "POST", "/admin/clients", string(create))
	require.Equal(t, http.StatusCreated, status, body)

	queryForm := "/admin/clients/-?client_id=" + url.QueryEscape(urlID)

	t.Run("get via query form", func(t *testing.T) {
		body, status := do(t, "GET", queryForm, "")
		require.Equal(t, http.StatusOK, status, body)
		assert.Equal(t, urlID, gjson.Get(body, "client_id").String())
		assert.Equal(t, "before", gjson.Get(body, "client_name").String())
	})

	t.Run("mismatched path and query IDs are rejected", func(t *testing.T) {
		_, status := do(t, "GET", "/admin/clients/other?client_id="+url.QueryEscape(urlID), "")
		assert.Equal(t, http.StatusBadRequest, status)
	})

	t.Run("partial object PATCH changes only provided fields", func(t *testing.T) {
		body, status := do(t, "PATCH", queryForm, `{"client_name":"after"}`)
		require.Equal(t, http.StatusOK, status, body)
		assert.Equal(t, "after", gjson.Get(body, "client_name").String())
		assert.Equal(t, "https://app.example.com/cb", gjson.Get(body, "redirect_uris.0").String())
		assert.Equal(t, "openid", gjson.Get(body, "scope").String())
		assert.Empty(t, gjson.Get(body, "client_secret").String())
	})

	t.Run("partial PATCH rejects unknown fields and client_id change", func(t *testing.T) {
		_, status := do(t, "PATCH", queryForm, `{"nope":true}`)
		assert.Equal(t, http.StatusBadRequest, status)
		_, status = do(t, "PATCH", queryForm, `{"client_id":"https://evil.example.com/x.json"}`)
		assert.Equal(t, http.StatusBadRequest, status)
	})

	t.Run("JSON Patch array form still works", func(t *testing.T) {
		body, status := do(t, "PATCH", queryForm, `[{"op":"replace","path":"/client_name","value":"patched"}]`)
		require.Equal(t, http.StatusOK, status, body)
		assert.Equal(t, "patched", gjson.Get(body, "client_name").String())
	})

	t.Run("rotate to a chosen secret keeps the old secret valid", func(t *testing.T) {
		body, status := do(t, "POST", "/admin/clients/-/secrets/rotate?client_id="+url.QueryEscape(urlID), `{"client_secret":"chosen-secret-value"}`)
		require.Equal(t, http.StatusOK, status, body)
		assert.Equal(t, "chosen-secret-value", gjson.Get(body, "client_secret").String())

		stored, err := reg.ClientManager().GetConcreteClient(ctx, urlID)
		require.NoError(t, err)
		assert.Len(t, stored.RotatedSecrets, 1)
	})

	t.Run("rotate rejects a too-short chosen secret", func(t *testing.T) {
		_, status := do(t, "POST", "/admin/clients/-/secrets/rotate?client_id="+url.QueryEscape(urlID), `{"client_secret":"short"}`)
		assert.Equal(t, http.StatusBadRequest, status)
	})

	t.Run("rotate without a body generates a secret", func(t *testing.T) {
		body, status := do(t, "POST", "/admin/clients/-/secrets/rotate?client_id="+url.QueryEscape(urlID), "")
		require.Equal(t, http.StatusOK, status, body)
		assert.NotEmpty(t, gjson.Get(body, "client_secret").String())
		assert.NotEqual(t, "chosen-secret-value", gjson.Get(body, "client_secret").String())
	})

	t.Run("delete rotated secrets and client via query form", func(t *testing.T) {
		_, status := do(t, "DELETE", "/admin/clients/-/secrets/rotate?client_id="+url.QueryEscape(urlID), "")
		assert.Equal(t, http.StatusOK, status)
		stored, err := reg.ClientManager().GetConcreteClient(ctx, urlID)
		require.NoError(t, err)
		assert.Empty(t, stored.RotatedSecrets)

		_, status = do(t, "DELETE", queryForm, "")
		assert.Equal(t, http.StatusNoContent, status)
		_, status = do(t, "GET", queryForm, "")
		assert.Equal(t, http.StatusNotFound, status)
	})

	t.Run("dash without query addresses the dash client", func(t *testing.T) {
		_, status := do(t, "GET", "/admin/clients/-", "")
		assert.Equal(t, http.StatusNotFound, status)
	})
}
