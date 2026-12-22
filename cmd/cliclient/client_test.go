// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package cliclient

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type captureTransport struct{ url string }

func (c *captureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	c.url = req.URL.String()
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Header: http.Header{}}, nil
}

func TestClientIDQueryTransport(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{
			"http://localhost:4445/admin/clients/https%3A%2F%2Fapp.example.com%2Fclient.json",
			"http://localhost:4445/admin/clients/-?client_id=https%3A%2F%2Fapp.example.com%2Fclient.json",
		},
		{
			"http://localhost:4445/admin/clients/https%3A%2F%2Fapp.example.com%2Fclient.json/secrets/rotate",
			"http://localhost:4445/admin/clients/-/secrets/rotate?client_id=https%3A%2F%2Fapp.example.com%2Fclient.json",
		},
		{
			"http://localhost:4445/admin/clients/plain-id",
			"http://localhost:4445/admin/clients/plain-id",
		},
		{
			"http://localhost:4445/admin/clients/-",
			"http://localhost:4445/admin/clients/-",
		},
		{
			"http://localhost:4445/admin/clients",
			"http://localhost:4445/admin/clients",
		},
	} {
		capture := &captureTransport{}
		tr := &clientIDQueryTransport{next: capture}
		req, err := http.NewRequest(http.MethodGet, tc.in, nil)
		require.NoError(t, err)
		res, err := tr.RoundTrip(req)
		require.NoError(t, err)
		require.NoError(t, res.Body.Close())
		assert.Equal(t, tc.want, capture.url)
	}
}
