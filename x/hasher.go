// Copyright © 2022 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package x

import (
	"context"

	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/x/hasherx"
	"github.com/ory/x/otelx"
)

var _ fosite.Hasher = (*Hasher)(nil)

// Hasher implements fosite.Hasher with PBKDF2-HMAC-SHA-512 only
// (CNSA-2.0-aligned profile for client secrets).
type Hasher struct {
	t      otelx.Provider
	pbkdf2 *hasherx.PBKDF2
}

type config interface {
	hasherx.PBKDF2Configurator
}

func NewHasher(t otelx.Provider, c config) *Hasher {
	return &Hasher{t: t, pbkdf2: hasherx.NewHasherPBKDF2(c)}
}

func (h *Hasher) Hash(ctx context.Context, data []byte) (_ []byte, err error) {
	ctx, span := h.t.Tracer(ctx).Tracer().Start(ctx, "x.hasher.Hash")
	defer otelx.End(span, &err)
	return h.pbkdf2.Generate(ctx, data)
}

func (h *Hasher) Compare(ctx context.Context, hash, data []byte) (err error) {
	ctx, span := h.t.Tracer(ctx).Tracer().Start(ctx, "x.hasher.Compare")
	defer otelx.End(span, &err)
	return hasherx.Compare(ctx, data, hash)
}
