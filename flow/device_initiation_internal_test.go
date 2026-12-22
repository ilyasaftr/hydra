// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package flow

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ory/x/sqlxx"
)

func TestMergeDeviceInitiationContextNullContext(t *testing.T) {
	// Regression: flows loaded from storage can carry a JSON null
	// context, which unmarshals into a nil map.
	f := &Flow{Context: sqlxx.JSONRawMessage("null")}
	require.NoError(t, f.mergeDeviceInitiationContext(&DeviceInitiationContext{
		InitiationIP: "203.0.113.7",
	}))
	var decoded map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(f.Context, &decoded))
	require.Contains(t, decoded, DeviceInitiationContextKey)
}

func TestHandleLoginRequestPreservesDeviceInitiationContext(t *testing.T) {
	// Regression: login handling replaced the flow context with the
	// login provider's (empty) context, wiping the device initiation
	// context before the consent screen could show it.
	f := &Flow{
		State:   FlowStateLoginInitialized,
		Context: sqlxx.JSONRawMessage(`{"klawu_device_initiation":{"initiation_ip":"203.0.113.7"}}`),
	}
	require.NoError(t, f.HandleLoginRequest(&HandledLoginRequest{
		Subject: "user-1",
		Context: sqlxx.JSONRawMessage("null"),
	}))
	var decoded map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(f.Context, &decoded))
	require.Contains(t, decoded, DeviceInitiationContextKey)

	// Provider keys merge in and win on conflict.
	f2 := &Flow{
		State:   FlowStateLoginInitialized,
		Context: sqlxx.JSONRawMessage(`{"klawu_device_initiation":{"initiation_ip":"203.0.113.7"},"shared":"old"}`),
	}
	require.NoError(t, f2.HandleLoginRequest(&HandledLoginRequest{
		Subject: "user-1",
		Context: sqlxx.JSONRawMessage(`{"shared":"new","extra":true}`),
	}))
	decoded = nil
	require.NoError(t, json.Unmarshal(f2.Context, &decoded))
	require.Contains(t, decoded, DeviceInitiationContextKey)
	require.JSONEq(t, `"new"`, string(decoded["shared"]))
	require.JSONEq(t, `true`, string(decoded["extra"]))
}
