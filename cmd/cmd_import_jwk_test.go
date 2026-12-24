// Copyright © 2022 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package cmd_test

import (
	"bytes"
	"cmp"
	_ "embed"
	"encoding/json"
	"testing"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/ory/hydra/v2/cmd"
	"github.com/ory/x/cmdx"
	"github.com/ory/x/snapshotx"
)

//go:embed stub/jwk.json
var stubJsonWebKeySet []byte

func TestImportJWKS(t *testing.T) {
	t.Parallel()

	c := cmd.NewKeysImportCmd()
	_ = setup(t, c)

	t.Run("case=imports ML-DSA-87 PEM without alg", func(t *testing.T) {
		actual := gjson.Parse(cmdx.ExecNoErr(t, c, uuid.Must(uuid.NewV4()).String(), "stub/mldsa87.key"))
		assert.Equal(t, "ML-DSA-87", actual.Get("keys.0.alg").String(), "%s", actual.Raw)
	})

	for _, tc := range [][2]string{
		{"ML-DSA-87", "stub/mldsa87.key"},
		{"ML-DSA-87", "stub/mldsa87.pub"},
		{"", "stub/jwk.json"},
	} {
		t.Run("case=imports encoded "+tc[1]+" key from file", func(t *testing.T) {
			args := []string{uuid.Must(uuid.NewV4()).String(), tc[1]}
			if len(tc[0]) > 0 {
				args = append(args, "--alg", tc[0])
			}

			actual := gjson.Parse(cmdx.ExecNoErr(t, c, args...))
			assert.Len(t, actual.Get("keys.0").Array(), 1, "%s", actual.Raw)
			assert.NotEmpty(t, actual.Get("keys.0.kid").String(), "%s", actual.Raw)
			assert.Equal(t, args[0], actual.Get("keys.0.set").String(), "%s", actual.Raw)
			assert.NotEmpty(t, actual.Get("keys.0.pub").String(), "%s", actual.Raw)
			assert.Equal(t, cmp.Or(tc[0], "ML-DSA-87"), actual.Get("keys.0.alg").String(), "%s", actual.Raw)
		})
	}

	// Classical keys are rejected: only ML-DSA-87 AKP keys are stored.
	for _, tc := range [][2]string{
		{"ES256", "stub/ecdh.key"},
		{"RS256", "stub/rsa.key"},
	} {
		t.Run("case=rejects "+tc[0]+" key from "+tc[1], func(t *testing.T) {
			_, _, err := cmdx.Exec(t, c, nil, uuid.Must(uuid.NewV4()).String(), tc[1], "--alg", tc[0])
			require.Error(t, err)
		})
	}

	t.Run("case=imports JWK key from STDIN", func(t *testing.T) {
		stdin := bytes.NewBuffer(stubJsonWebKeySet)

		stdout, stderr, err := cmdx.Exec(t, c, stdin, uuid.Must(uuid.NewV4()).String())
		require.NoError(t, err, stderr)

		snapshotx.SnapshotT(t, json.RawMessage(stdout), snapshotx.ExceptNestedKeys("set", "kid"))
	})
}
