// Copyright © 2022 Ory Corp
// SPDX-License-Identifier: Apache-2.0

//go:build hsm

package hsm_test

import (
	"context"
	"testing"

	"github.com/ThalesGroup/crypto11"
	"github.com/go-jose/go-jose/v4"
	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/ory/hydra/v2/driver/config"
	"github.com/ory/hydra/v2/hsm"
	"github.com/ory/hydra/v2/jwk"
	"github.com/ory/hydra/v2/x"
	"github.com/ory/x/configx"
	"github.com/ory/x/logrusx"
)

// CNSA-2.0-aligned profile: PKCS#11 in this build has no ML-DSA-87
// mechanism, HSM is unused and not in production builds, and the HSM key
// manager must fail closed instead of generating or serving classical
// (RSA/ECDSA) keys. The previous mock tests asserted classical key
// generation/retrieval and were removed with the SoftHSM CI job; enabling
// a classical HSM path would need a new named exception.
func newFailClosedKeyManager(t *testing.T) (*hsm.KeyManager, *MockContext, *gomock.Controller) {
	t.Helper()
	ctrl := gomock.NewController(t)
	hsmContext := NewMockContext(ctrl)
	c := config.MustNew(t, logrusx.New("", ""), configx.SkipValidation())
	return hsm.NewKeyManager(hsmContext, c), hsmContext, ctrl
}

func TestKeyManager_GenerateAndPersistKeySetFailsClosed(t *testing.T) {
	m, hsmContext, ctrl := newFailClosedKeyManager(t)
	defer ctrl.Finish()

	hsmContext.EXPECT().
		FindKeyPairs(gomock.Nil(), gomock.Eq([]byte(x.OpenIDConnectKeyName))).
		Return(nil, nil)
	// No GenerateRSA/ECDSAKeyPair expectation: gomock fails the test if
	// classical key generation is attempted.

	_, err := m.GenerateAndPersistKeySet(context.TODO(), x.OpenIDConnectKeyName, "kid", "ML-DSA-87", "sig")
	assert.ErrorIs(t, err, jwk.ErrUnsupportedKeyAlgorithm)
}

func TestKeyManager_GetKeyFailsClosed(t *testing.T) {
	m, hsmContext, ctrl := newFailClosedKeyManager(t)
	defer ctrl.Finish()

	keyPair := NewMockSignerDecrypter(ctrl)
	hsmContext.EXPECT().
		FindKeyPair(gomock.Eq([]byte("kid")), gomock.Eq([]byte(x.OpenIDConnectKeyName))).
		Return(keyPair, nil)

	_, err := m.GetKey(context.TODO(), x.OpenIDConnectKeyName, "kid")
	assert.ErrorIs(t, err, jwk.ErrUnsupportedKeyAlgorithm)
}

func TestKeyManager_GetKeySetFailsClosed(t *testing.T) {
	m, hsmContext, ctrl := newFailClosedKeyManager(t)
	defer ctrl.Finish()

	keyPair := NewMockSignerDecrypter(ctrl)
	hsmContext.EXPECT().
		FindKeyPairs(gomock.Nil(), gomock.Eq([]byte(x.OpenIDConnectKeyName))).
		Return([]crypto11.Signer{keyPair}, nil)
	hsmContext.EXPECT().
		GetAttribute(gomock.Eq(keyPair), gomock.Eq(crypto11.CkaId)).
		Return(pkcs11.NewAttribute(pkcs11.CKA_ID, []byte("kid")), nil)

	_, err := m.GetKeySet(context.TODO(), x.OpenIDConnectKeyName)
	assert.ErrorIs(t, err, jwk.ErrUnsupportedKeyAlgorithm)
}

func TestKeyManager_PreGeneratedKeysRejected(t *testing.T) {
	m, _, ctrl := newFailClosedKeyManager(t)
	defer ctrl.Finish()

	require.ErrorIs(t, m.AddKey(context.TODO(), x.OpenIDConnectKeyName, &jose.JSONWebKey{}), hsm.ErrPreGeneratedKeys)
	require.ErrorIs(t, m.AddKeySet(context.TODO(), x.OpenIDConnectKeyName, &jose.JSONWebKeySet{}), hsm.ErrPreGeneratedKeys)
	require.ErrorIs(t, m.UpdateKey(context.TODO(), x.OpenIDConnectKeyName, &jose.JSONWebKey{}), hsm.ErrPreGeneratedKeys)
	require.ErrorIs(t, m.UpdateKeySet(context.TODO(), x.OpenIDConnectKeyName, &jose.JSONWebKeySet{}), hsm.ErrPreGeneratedKeys)
}
