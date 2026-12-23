package hasherx

import (
	"context"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"math"
	"regexp"
	"strings"

	"github.com/pkg/errors"
	"golang.org/x/crypto/pbkdf2"
)

var ErrUnknownHashAlgorithm = errors.New("unknown hash algorithm")

// Compare the given password with the given hash. Only
// PBKDF2-HMAC-SHA-512 hashes are understood
// (CNSA-2.0-aligned profile); bcrypt/argon2 and PBKDF2 with any
// other digest are rejected.
func Compare(ctx context.Context, password []byte, hash []byte) error {
	if IsPbkdf2Hash(hash) {
		return ComparePbkdf2(ctx, password, hash)
	}
	return errors.WithStack(ErrUnknownHashAlgorithm)
}

func ComparePbkdf2(_ context.Context, password []byte, hash []byte) error {
	p, salt, hash, err := decodePbkdf2Hash(string(hash))
	if err != nil {
		return err
	}
	otherHash := pbkdf2.Key(password, salt, int(p.Iterations), int(p.KeyLength), sha512.New)
	if subtle.ConstantTimeCompare(hash, otherHash) == 1 {
		return nil
	}
	return errors.WithStack(ErrMismatchedHashAndPassword)
}

var isPbkdf2Hash = regexp.MustCompile(`^\$pbkdf2-sha512\$`)

func IsPbkdf2Hash(hash []byte) bool {
	return isPbkdf2Hash.Match(hash)
}

// decodePbkdf2Hash decodes a PBKDF2-HMAC-SHA-512 encoded hash.
// format: $pbkdf2-sha512$i=<iterations>,l=<length>$<salt>$<hash>
func decodePbkdf2Hash(encodedHash string) (p *PBKDF2Config, salt, hash []byte, err error) {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 5 || parts[1] != "pbkdf2-sha512" {
		return nil, nil, nil, ErrInvalidHash
	}
	p = new(PBKDF2Config)
	p.Algorithm = "sha512"
	_, err = fmt.Sscanf(parts[2], "i=%d,l=%d", &p.Iterations, &p.KeyLength)
	if err != nil {
		return nil, nil, nil, err
	}
	salt, err = base64.RawStdEncoding.Strict().DecodeString(parts[3])
	if err != nil {
		return nil, nil, nil, err
	}
	if uint(len(salt)) > math.MaxUint32 {
		return nil, nil, nil, ErrInvalidHash
	}
	p.SaltLength = uint32(len(salt))
	hash, err = base64.RawStdEncoding.Strict().DecodeString(parts[4])
	if err != nil {
		return nil, nil, nil, err
	}
	if uint(len(hash)) > math.MaxUint32 {
		return nil, nil, nil, ErrInvalidHash
	}
	p.KeyLength = uint32(len(hash))
	return p, salt, hash, nil
}
