// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package consent

import (
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/hydra/v2/fosite"
)

func TestDeviceInitiationContext(t *testing.T) {
	initiatedAt := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	request := fosite.NewDeviceRequest()
	request.RequestedAt = initiatedAt
	request.Form = url.Values{
		fosite.DPoPJKTFormParameter:            {"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyzABCDEFGH"},
		fosite.DeviceInitiationIPFormParameter: {"203.0.113.7"},
	}

	initiation := deviceInitiationContext(request)
	require.NotNil(t, initiation)
	assert.Equal(t, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyzABCDEFGH", initiation.DPoPJKT)
	assert.Equal(t, "203.0.113.7", initiation.InitiationIP)
	assert.True(t, initiatedAt.Equal(initiation.InitiatedAt))
}

func TestDeviceInitiationContextDropsMalformedValues(t *testing.T) {
	request := fosite.NewDeviceRequest()
	request.Form = url.Values{
		fosite.DPoPJKTFormParameter:            {"not-a-thumbprint"},
		fosite.DeviceInitiationIPFormParameter: {"not-an-ip"},
	}
	initiation := deviceInitiationContext(request)
	require.NotNil(t, initiation)
	assert.Empty(t, initiation.DPoPJKT)
	assert.Empty(t, initiation.InitiationIP)
}
