// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDeviceInitiationIP(t *testing.T) {
	for _, tc := range []struct {
		name       string
		headers    map[string]string
		remoteAddr string
		want       string
	}{
		{
			name:       "x-real-ip wins over forwarded-for",
			headers:    map[string]string{"x-real-ip": "203.0.113.7", "x-forwarded-for": "198.51.100.9"},
			remoteAddr: "10.0.0.1:1234",
			want:       "203.0.113.7",
		},
		{
			name:       "forwarded-for first entry",
			headers:    map[string]string{"x-forwarded-for": "198.51.100.9, 10.0.0.1"},
			remoteAddr: "10.0.0.1:1234",
			want:       "198.51.100.9",
		},
		{
			name:       "remote addr fallback",
			remoteAddr: "192.0.2.55:4321",
			want:       "192.0.2.55",
		},
		{
			name:       "malformed headers fall through",
			headers:    map[string]string{"x-real-ip": "spoofed", "x-forwarded-for": "also-bad"},
			remoteAddr: "192.0.2.55:4321",
			want:       "192.0.2.55",
		},
		{
			name:       "nothing usable",
			remoteAddr: "not-an-addr",
			want:       "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := http.NewRequest(http.MethodPost, "/oauth2/device/auth", nil)
			assert.NoError(t, err)
			for k, v := range tc.headers {
				r.Header.Set(k, v)
			}
			r.RemoteAddr = tc.remoteAddr
			assert.Equal(t, tc.want, deviceInitiationIP(r))
		})
	}
}
