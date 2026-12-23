// Copyright © 2022 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package x

import (
	"crypto/sha512"

	"github.com/ory/x/randx"
)

var secretCharSet = []rune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890_-.~")

func GenerateSecret(length int) ([]byte, error) {
	secret, err := randx.RuneSequence(length, secretCharSet)
	if err != nil {
		return []byte{}, err
	}
	return []byte(string(secret)), nil
}

// HashStringSecret hashes the secret with SHA-512, yielding the 64-byte key material
// used for HMAC-SHA-512 and as HKDF-SHA-512 input for AEAD keys.
func HashStringSecret(secret string) []byte {
	return HashByteSecret([]byte(secret))
}

// HashByteSecret hashes the secret with SHA-512, yielding the 64-byte key material
// used for HMAC-SHA-512 and as HKDF-SHA-512 input for AEAD keys.
func HashByteSecret(secret []byte) []byte {
	r := sha512.Sum512(secret)
	return r[:]
}
