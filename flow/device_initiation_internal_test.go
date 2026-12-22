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
