// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package flow

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHandleConsentRequestStripsCnf(t *testing.T) {
	f := &Flow{State: FlowStateConsentInitialized}
	err := f.HandleConsentRequest(&AcceptOAuth2ConsentRequest{
		Session: &AcceptOAuth2ConsentRequestSession{
			IDToken:     map[string]interface{}{"cnf": map[string]interface{}{"jkt#S512": "fake"}, "name": "alice"},
			AccessToken: map[string]interface{}{"cnf": map[string]interface{}{"jkt#S512": "fake"}, "role": "admin"},
		},
	})
	require.NoError(t, err)
	assert.NotContains(t, f.SessionIDToken, "cnf")
	assert.NotContains(t, f.SessionAccessToken, "cnf")
	assert.Equal(t, "alice", f.SessionIDToken["name"])
	assert.Equal(t, "admin", f.SessionAccessToken["role"])
}
