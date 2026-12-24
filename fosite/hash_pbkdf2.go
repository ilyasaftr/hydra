// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package fosite

import (
	"context"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/pbkdf2"
)

// PBKDF2Hasher hashes client secrets with PBKDF2-HMAC-SHA-512
// (CNSA-2.0-aligned profile), OWASP iteration count, 16-byte salt,
// 64-byte derived key, in the $pbkdf2-sha512$i=...,l=... format
// the hasherx comparator understands.
type PBKDF2Hasher struct {
	Iterations int
}

const pbkdf2Iterations = 210000

func (h *PBKDF2Hasher) Hash(_ context.Context, data []byte) ([]byte, error) {
	iterations := h.Iterations
	if iterations < pbkdf2Iterations {
		iterations = pbkdf2Iterations
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	key := pbkdf2.Key(data, salt, iterations, 64, sha512.New)
	return []byte(fmt.Sprintf("$pbkdf2-sha512$i=%d,l=64$%s$%s",
		iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key))), nil
}

func (h *PBKDF2Hasher) Compare(_ context.Context, hash, data []byte) error {
	parts := strings.Split(string(hash), "$")
	if len(parts) != 5 || parts[1] != "pbkdf2-sha512" {
		return errors.New("unknown hash algorithm")
	}
	var iterations, keyLen int
	if _, err := fmt.Sscanf(parts[2], "i=%d,l=%d", &iterations, &keyLen); err != nil {
		return err
	}
	salt, err := base64.RawStdEncoding.Strict().DecodeString(parts[3])
	if err != nil {
		return err
	}
	want, err := base64.RawStdEncoding.Strict().DecodeString(parts[4])
	if err != nil {
		return err
	}
	got := pbkdf2.Key(data, salt, iterations, keyLen, sha512.New)
	if subtle.ConstantTimeCompare(want, got) != 1 {
		return errors.New("mismatched hash and password")
	}
	return nil
}
