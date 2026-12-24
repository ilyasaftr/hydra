// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package fosite_test

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/ory/hydra/v2/fosite"
)

func TestAccessTokenTypeDPoP(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		requester fosite.Requester
		jkt       string
		tokenType string
	}{
		{
			name:      "nil requester is bearer",
			requester: nil,
			tokenType: "bearer",
		},
		{
			name:      "unbound is bearer",
			requester: fosite.NewAccessRequest(&fosite.DefaultSession{}),
			tokenType: "bearer",
		},
		{
			name: "stored dpop_jkt form value is DPoP",
			requester: func() fosite.Requester {
				ar := fosite.NewAccessRequest(&fosite.DefaultSession{})
				ar.Form = url.Values{fosite.DPoPJKTFormParameter: {"form-thumbprint"}}
				return ar
			}(),
			jkt:       "form-thumbprint",
			tokenType: "DPoP",
		},
		{
			name: "session cnf jkt#S512 fallback is DPoP",
			requester: func() fosite.Requester {
				sess := &fosite.DefaultSession{}
				fosite.SetDPoPConfirmation(sess, "session-thumbprint")
				return fosite.NewAccessRequest(sess)
			}(),
			jkt:       "session-thumbprint",
			tokenType: "DPoP",
		},
		{
			name: "form value wins over session cnf jkt#S512",
			requester: func() fosite.Requester {
				sess := &fosite.DefaultSession{}
				fosite.SetDPoPConfirmation(sess, "session-thumbprint")
				ar := fosite.NewAccessRequest(sess)
				ar.Form = url.Values{fosite.DPoPJKTFormParameter: {"form-thumbprint"}}
				return ar
			}(),
			jkt:       "form-thumbprint",
			tokenType: "DPoP",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.jkt, fosite.DPoPBoundJKT(tc.requester))
			assert.Equal(t, tc.tokenType, fosite.AccessTokenType(tc.requester))
		})
	}
}
