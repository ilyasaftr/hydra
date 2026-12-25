// Copyright © 2022 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package spec

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ory/jsonschema/v3"
)

func TestConfigSchema(t *testing.T) {
	c := jsonschema.NewCompiler()
	require.NoError(t, AddConfigSchema(c))

	_, err := c.Compile(context.Background(), ConfigSchemaID)
	require.NoError(t, err)
}

// TestEmbeddedConfigSchemaCoversRenderedSchema guards against the embedded
// spec/config.json drifting from .schema/config.schema.json: every property
// path in the rendered schema must exist in the embedded schema that config
// validation actually uses.
func TestEmbeddedConfigSchemaCoversRenderedSchema(t *testing.T) {
	rendered, err := os.ReadFile(filepath.Join("..", ".schema", "config.schema.json"))
	require.NoError(t, err)

	var renderedDoc, embeddedDoc map[string]any
	require.NoError(t, json.Unmarshal(rendered, &renderedDoc))
	require.NoError(t, json.Unmarshal(ConfigValidationSchema, &embeddedDoc))

	var walk func(path string, renderedNode, embeddedNode map[string]any)
	walk = func(path string, renderedNode, embeddedNode map[string]any) {
		renderedProps, _ := renderedNode["properties"].(map[string]any)
		embeddedProps, _ := embeddedNode["properties"].(map[string]any)
		for name, child := range renderedProps {
			childPath := path + "." + name
			embeddedChild, ok := embeddedProps[name].(map[string]any)
			require.True(t, ok, "embedded spec/config.json missing property %s", childPath)
			if childMap, ok := child.(map[string]any); ok {
				walk(childPath, childMap, embeddedChild)
			}
		}
	}
	walk("", renderedDoc, embeddedDoc)

	for _, required := range []string{
		"oauth2.grant_types_disabled",
		"jwks.admin_api.expose_private_keys",
		"feature_flags.strict_client_assertions",
	} {
		node := embeddedDoc
		for _, part := range strings.Split(required, ".") {
			props, _ := node["properties"].(map[string]any)
			next, ok := props[part].(map[string]any)
			require.True(t, ok, "embedded spec/config.json missing %s", required)
			node = next
		}
	}
}
