// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package dpop_test

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/hydra/v2/fosite/handler/dpop"
)

func validJKT() string {
	sum := sha512.Sum512([]byte("test key"))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestValidJKT(t *testing.T) {
	assert.True(t, dpop.ValidJKT(validJKT()))
	for _, tc := range []string{
		"",
		"short",
		validJKT() + "x",      // 87 chars
		validJKT()[:85],       // 85 chars
		validJKT()[:85] + "=", // padded encoding is not canonical
		validJKT()[:85] + "+", // standard base64 alphabet, not base64url
		validJKT()[:85] + "/", // standard base64 alphabet, not base64url
		"!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!", // 86 invalid chars
	} {
		assert.False(t, dpop.ValidJKT(tc), tc)
	}
	// An 86-char value whose last character carries non-zero padding bits
	// is not the canonical encoding of its 64 bytes.
	nonCanonical := []byte(validJKT())
	nonCanonical[85] = 'B' // decodes to the same bytes as 'A' would, with padding bits set
	if string(nonCanonical) != validJKT() {
		assert.False(t, dpop.ValidJKT(string(nonCanonical)))
	}
}

func TestValidateBindingParameter(t *testing.T) {
	jkt := validJKT()
	for _, tc := range []struct {
		d        string
		form     url.Values
		required bool
		wantJKT  string
		wantErr  bool
	}{
		{d: "opt-in", form: url.Values{"dpop_jkt": {jkt}, "dpop_jkt_method": {"S512"}}, wantJKT: jkt},
		{d: "jkt without method", form: url.Values{"dpop_jkt": {jkt}}, wantErr: true},
		{d: "method without jkt", form: url.Values{"dpop_jkt_method": {"S512"}}, wantErr: true},
		{d: "S256 method rejected", form: url.Values{"dpop_jkt": {jkt}, "dpop_jkt_method": {"S256"}}, wantErr: true},
		{d: "unbound optional", form: url.Values{}},
		{d: "required satisfied", form: url.Values{"dpop_jkt": {jkt}, "dpop_jkt_method": {"S512"}}, required: true, wantJKT: jkt},
		{d: "required missing", form: url.Values{}, required: true, wantErr: true},
		{d: "malformed", form: url.Values{"dpop_jkt": {"not-a-thumbprint"}}, wantErr: true},
		{d: "empty value", form: url.Values{"dpop_jkt": {""}}, wantErr: true},
		{d: "duplicate", form: url.Values{"dpop_jkt": {jkt, jkt}, "dpop_jkt_method": {"S512"}}, wantErr: true},
		{d: "duplicate different", form: url.Values{"dpop_jkt": {jkt, validJKT()}, "dpop_jkt_method": {"S512"}}, required: true, wantErr: true},
	} {
		t.Run(tc.d, func(t *testing.T) {
			got, err := dpop.ValidateBindingParameter(tc.form, tc.required, "required hint")
			if tc.wantErr {
				require.Error(t, err)
				assert.ErrorIs(t, err, fosite.ErrInvalidRequest)
				assert.Empty(t, got)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tc.wantJKT, got)
			}
		})
	}
}

type legacyOnlyConfig struct{ clients []string }

func (c legacyOnlyConfig) GetDeviceDPoPRequiredClients(context.Context) []string {
	return c.clients
}

func TestRequiredClients(t *testing.T) {
	ctx := context.Background()

	// No provider: nobody is required, opt-in still works.
	assert.Nil(t, dpop.RequiredClients(ctx, struct{}{}))
	assert.False(t, dpop.IsRequiredClient(ctx, struct{}{}, "klawu-cli"))

	// Legacy device-only provider is honored as fallback.
	legacy := legacyOnlyConfig{clients: []string{"klawu-cli"}}
	assert.Equal(t, []string{"klawu-cli"}, dpop.RequiredClients(ctx, legacy))
	assert.True(t, dpop.IsRequiredClient(ctx, legacy, "klawu-cli"))

	// fosite.Config unions the generalized and legacy lists.
	cfg := &fosite.Config{
		DPoPRequiredClients:       []string{"a", "klawu-cli"},
		DeviceDPoPRequiredClients: []string{"klawu-cli", "b"},
	}
	assert.Equal(t, []string{"a", "klawu-cli", "b"}, dpop.RequiredClients(ctx, cfg))
}

func TestClientMustBind(t *testing.T) {
	ctx := context.Background()
	cfg := &fosite.Config{DPoPRequiredClients: []string{"klawu-cli"}}

	assert.True(t, dpop.ClientMustBind(ctx, cfg, &fosite.DefaultClient{ID: "klawu-cli"}),
		"config-listed client must bind")
	assert.True(t, dpop.ClientMustBind(ctx, cfg, &fosite.DefaultClient{
		ID: "third-party", DPoPBoundAccessTokensRequired: true,
	}), "dpop_bound_access_tokens_required client must bind without a config edit")
	assert.False(t, dpop.ClientMustBind(ctx, cfg, &fosite.DefaultClient{
		ID: "third-party", DPoPBoundAccessTokensRequired: false,
	}))
	assert.False(t, dpop.ClientMustBind(ctx, cfg, &fosite.DefaultClient{ID: "third-party"}),
		"client without the metadata and not config-listed may opt in")
	assert.False(t, dpop.ClientMustBind(ctx, cfg, nil))
}
