// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package jwksx

import (
	"crypto/mldsa"
	"crypto/x509"

	"github.com/go-jose/go-jose/v4"
	"github.com/gofrs/uuid"
	"github.com/pkg/errors"
)

// GenerateSigningKeys generates a JSON Web Key Set for signing.
// Only ML-DSA-87 keys are generated (CNSA-2.0-aligned profile).
func GenerateSigningKeys(id, alg string, bits int) (*jose.JSONWebKeySet, error) {
	if id == "" {
		id = uuid.Must(uuid.NewV4()).String()
	}
	key, err := generate(jose.SignatureAlgorithm(alg), bits)
	if err != nil {
		return nil, err
	}
	return &jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{
			{
				Algorithm:    alg,
				Use:          "sig",
				Key:          key,
				KeyID:        id,
				Certificates: []*x509.Certificate{},
			},
		},
	}, nil
}

// GenerateSigningKeysAvailableAlgorithms lists available algorithms that are supported by GenerateSigningKeys.
func GenerateSigningKeysAvailableAlgorithms() []string {
	return []string{string(jose.MLDSA87)}
}

func generate(alg jose.SignatureAlgorithm, bits int) (*mldsa.PrivateKey, error) {
	if alg != jose.MLDSA87 {
		return nil, errors.Errorf(`jwksx: only ML-DSA-87 signing keys are generated, unknown algorithm was requested: "%s"`, alg)
	}
	if bits != 0 {
		return nil, errors.Errorf(`jwksx: "%s" does not support arbitrary key length`, alg)
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	return key, errors.Wrapf(err, "jwks: unable to generate key")
}
