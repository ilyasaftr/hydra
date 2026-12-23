// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

//go:build !commercial

// Package aead provides the authenticated cipher (AEAD) that Ory uses to
// seal opaque payloads such as pagination tokens and cookies:
// AES-256-GCM (CNSA-2.0-aligned profile).
package aead

import (
	"crypto/aes"
	"crypto/cipher"

	"github.com/pkg/errors"
)

// New returns the AES-256-GCM AEAD that seals opaque payloads under
// the given 32-byte key.
func New(key [32]byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, errors.Wrap(err, "cannot create AES-256 cipher")
	}
	a, err := cipher.NewGCM(block)
	return a, errors.Wrap(err, "cannot create AES-256-GCM AEAD")
}
