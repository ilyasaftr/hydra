// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package flow_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/hydra/v2/client"
	"github.com/ory/hydra/v2/flow"
)

func TestHandleDeviceUserAuthRequestMergesInitiationContext(t *testing.T) {
	initiatedAt := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	f := &flow.Flow{
		State:   flow.DeviceFlowStateUnused,
		Context: []byte(`{"existing":"kept"}`),
	}
	err := f.HandleDeviceUserAuthRequest(&flow.HandledDeviceUserAuthRequest{
		Client:              &client.Client{ID: "klawu-cli"},
		DeviceCodeRequestID: "req-1",
		Initiation: &flow.DeviceInitiationContext{
			DPoPJKT:      "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
			InitiationIP: "203.0.113.7",
			InitiatedAt:  initiatedAt,
		},
	})
	require.NoError(t, err)

	var contextMap map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(f.Context, &contextMap))
	assert.JSONEq(t, `"kept"`, string(contextMap["existing"]))

	var initiation flow.DeviceInitiationContext
	require.NoError(t, json.Unmarshal(contextMap[flow.DeviceInitiationContextKey], &initiation))
	assert.Equal(t, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ", initiation.DPoPJKT)
	assert.Equal(t, "203.0.113.7", initiation.InitiationIP)
	assert.True(t, initiatedAt.Equal(initiation.InitiatedAt))

	// The consent request exposes the context verbatim.
	consent := f.GetConsentRequest("challenge")
	assert.Equal(t, f.Context, consent.Context)
}

func TestHandleDeviceUserAuthRequestWithoutInitiationKeepsContext(t *testing.T) {
	f := &flow.Flow{State: flow.DeviceFlowStateUnused}
	err := f.HandleDeviceUserAuthRequest(&flow.HandledDeviceUserAuthRequest{
		Client:              &client.Client{ID: "klawu-cli"},
		DeviceCodeRequestID: "req-1",
	})
	require.NoError(t, err)
	assert.Empty(t, f.Context)
}

func TestHandleDeviceUserAuthRequestWithNullContext(t *testing.T) {
	// A persisted flow whose context column holds JSON null must not
	// panic when the initiation context is merged into it.
	f := &flow.Flow{
		State:   flow.DeviceFlowStateUnused,
		Context: []byte(`null`),
	}
	err := f.HandleDeviceUserAuthRequest(&flow.HandledDeviceUserAuthRequest{
		Client:              &client.Client{ID: "klawu-cli"},
		DeviceCodeRequestID: "req-1",
		Initiation: &flow.DeviceInitiationContext{
			DPoPJKT: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
		},
	})
	require.NoError(t, err)

	var contextMap map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(f.Context, &contextMap))
	assert.Contains(t, contextMap, flow.DeviceInitiationContextKey)
}
