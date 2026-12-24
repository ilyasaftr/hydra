// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package rfc8628_test

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/hydra/v2/fosite/handler/rfc8628"
	"github.com/ory/hydra/v2/fosite/storage"
)

// A redeemed device code that is presented again by the same client must
// revoke the tokens issued from it; a different client presenting the used
// code must not be able to trigger that revocation.
func TestDeviceCodeReuseRevokesIssuedTokens(t *testing.T) {
	for _, tc := range []struct {
		name        string
		reuseClient string
		wantRevoked bool
	}{
		{name: "same client reuse revokes", reuseClient: "foo", wantRevoked: true},
		{name: "different client reuse does not revoke", reuseClient: "bar", wantRevoked: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := storage.NewMemoryStore()
			strategy := RFC8628HMACSHAStrategy
			h := rfc8628.DeviceCodeTokenEndpointHandler{
				Strategy: &mockDeviceCodeStrategyProvider{
					deviceRateLimitStrategy: &strategy,
					deviceCodeStrategy:      &strategy,
					userCodeStrategy:        &strategy,
					coreStrategy:            hmacshaStrategyOAuth,
				},
				Storage: store,
				Config: &fosite.Config{
					ScopeStrategy:            fosite.HierarchicScopeStrategy,
					AudienceMatchingStrategy: fosite.DefaultAudienceMatchingStrategy,
					AccessTokenLifespan:      time.Minute,
					RefreshTokenScopes:       []string{"offline"},
				},
			}

			client := func(id string) *fosite.DefaultClient {
				return &fosite.DefaultClient{
					ID:         id,
					GrantTypes: fosite.Arguments{"urn:ietf:params:oauth:grant-type:device_code", "refresh_token"},
					Scopes:     fosite.Arguments{"foo", "offline"},
				}
			}
			code, signature, err := strategy.GenerateDeviceCode(context.Background())
			require.NoError(t, err)
			_, userCodeSignature, err := strategy.GenerateUserCode(context.Background())
			require.NoError(t, err)

			sess := &fosite.DefaultSession{Subject: "user", ExpiresAt: map[fosite.TokenType]time.Time{
				fosite.DeviceCode: time.Now().UTC().Add(10 * time.Minute),
			}}
			require.NoError(t, store.CreateDeviceAuthSession(context.Background(), signature, userCodeSignature, &fosite.DeviceRequest{
				UserCodeState: fosite.UserCodeAccepted,
				Request: fosite.Request{
					ID:             "device-request-1",
					Client:         client("foo"),
					RequestedScope: fosite.Arguments{"foo", "offline"},
					GrantedScope:   fosite.Arguments{"foo", "offline"},
					Session:        sess,
					RequestedAt:    time.Now().UTC(),
					Form:           url.Values{},
				},
			}))

			poll := func(clientID string) (*fosite.AccessRequest, error) {
				areq := &fosite.AccessRequest{
					GrantTypes: fosite.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
					Request: fosite.Request{
						ID:          "poll-request",
						Client:      client(clientID),
						Session:     &fosite.DefaultSession{},
						RequestedAt: time.Now().UTC(),
						Form:        url.Values{"device_code": {code}},
					},
				}
				return areq, h.HandleTokenEndpointRequest(context.Background(), areq)
			}

			areq, err := poll("foo")
			require.NoError(t, err)
			resp := fosite.NewAccessResponse()
			require.NoError(t, h.PopulateTokenEndpointResponse(context.Background(), areq, resp))
			require.NotEmpty(t, resp.AccessToken)
			require.NotEmpty(t, resp.GetExtra("refresh_token"))
			require.Len(t, store.AccessTokens, 1)
			require.Len(t, store.RefreshTokens, 1)

			// Second redemption attempt with the same device code.
			_, err = poll(tc.reuseClient)
			require.Error(t, err)
			assert.True(t, errors.Is(err, fosite.ErrInvalidGrant), "reuse error = %v", err)

			if tc.wantRevoked {
				assert.Empty(t, store.AccessTokens, "access token must be revoked on reuse")
				_, err := store.GetRefreshTokenSession(context.Background(), hmacshaStrategyOAuth.RefreshTokenSignature(context.Background(), resp.GetExtra("refresh_token").(string)), &fosite.DefaultSession{})
				assert.Error(t, err, "refresh token must be revoked on reuse")
			} else {
				assert.Len(t, store.AccessTokens, 1, "cross-client reuse must not revoke access token")
				assert.Len(t, store.RefreshTokens, 1, "cross-client reuse must not revoke refresh token")
			}
		})
	}
}
