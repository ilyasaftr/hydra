// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLimitRequestBody(t *testing.T) {
	var readErr error
	var readBytes int
	handler := limitRequestBody(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		readBytes = len(body)
		readErr = err
	}), 16)

	t.Run("body within limit", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("0123456789abcdef"))
		handler.ServeHTTP(httptest.NewRecorder(), req)
		require.NoError(t, readErr)
		assert.Equal(t, 16, readBytes)
	})

	t.Run("body over limit", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("a", 1024)))
		handler.ServeHTTP(httptest.NewRecorder(), req)
		require.Error(t, readErr)
		var maxBytesErr *http.MaxBytesError
		require.ErrorAs(t, readErr, &maxBytesErr)
		assert.LessOrEqual(t, readBytes, 16)
	})

	t.Run("no body", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		handler.ServeHTTP(httptest.NewRecorder(), req)
		require.NoError(t, readErr)
	})
}
