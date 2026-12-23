// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package driver

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/gorilla/sessions"

	"github.com/ory/x/cookiex"
)

// cookieStore is a sessions.Store sealing cookie values with
// AES-256-GCM under HKDF-SHA-512-derived keys (cookiex), replacing
// the gorilla securecookie store (HMAC-SHA-256 + AES-CTR).
type cookieStore struct {
	codec   *cookiex.Codec[map[string]string]
	options *sessions.Options
}

func newCookieStore(secrets [][]byte, options *sessions.Options) (*cookieStore, error) {
	// MaxAge zero disables the codec-internal age check; cookie
	// expiry is governed by the Options each caller sets, as with
	// the previous store's MaxAge(0).
	codec, err := cookiex.New[map[string]string]("hydra/session", secrets, cookiex.WithMaxAge(0))
	if err != nil {
		return nil, err
	}
	return &cookieStore{codec: codec, options: options}, nil
}

func (s *cookieStore) Get(r *http.Request, name string) (*sessions.Session, error) {
	session, err := s.New(r, name)
	if err == nil {
		session.IsNew = false
	}
	return session, err
}

func (s *cookieStore) New(r *http.Request, name string) (*sessions.Session, error) {
	session := sessions.NewSession(s, name)
	options := *s.options
	session.Options = &options
	session.IsNew = true
	values, err := s.codec.Get(r, name)
	if errors.Is(err, http.ErrNoCookie) {
		// No cookie yet: a fresh session, as with gorilla's store.
		return session, nil
	}
	if err != nil {
		return session, err
	}
	for k, v := range values {
		session.Values[k] = v
	}
	session.IsNew = false
	return session, nil
}

func (s *cookieStore) Save(r *http.Request, w http.ResponseWriter, session *sessions.Session) error {
	if session.Options.MaxAge < 0 {
		http.SetCookie(w, &http.Cookie{
			Name:     session.Name(),
			Value:    "",
			Path:     session.Options.Path,
			Domain:   session.Options.Domain,
			MaxAge:   -1,
			Secure:   session.Options.Secure,
			HttpOnly: session.Options.HttpOnly,
			SameSite: session.Options.SameSite,
		})
		return nil
	}
	values := make(map[string]string, len(session.Values))
	for k, v := range session.Values {
		ks, ok := k.(string)
		if !ok {
			return fmt.Errorf("cookie session key %v is not a string", k)
		}
		vs, ok := v.(string)
		if !ok {
			return fmt.Errorf("cookie session value for %q is not a string", ks)
		}
		values[ks] = vs
	}
	cookie := &http.Cookie{
		Name:     session.Name(),
		Path:     session.Options.Path,
		Domain:   session.Options.Domain,
		MaxAge:   session.Options.MaxAge,
		Secure:   session.Options.Secure,
		HttpOnly: session.Options.HttpOnly,
		SameSite: session.Options.SameSite,
	}
	if session.Options.MaxAge > 0 {
		cookie.Expires = time.Now().Add(time.Duration(session.Options.MaxAge) * time.Second)
	}
	return s.codec.Set(w, cookie, values)
}
