// Copyright © 2022 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package cliclient

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/pkg/errors"

	"github.com/ory/x/cmdx"

	"github.com/spf13/cobra"

	hydra "github.com/ory/hydra-client-go/v2"
)

type ContextKey int

const (
	ClientContextKey ContextKey = iota + 1
	OAuth2URLOverrideContextKey
)

func GetOAuth2URLOverride(cmd *cobra.Command, fallback *url.URL) *url.URL {
	if override, ok := cmd.Context().Value(OAuth2URLOverrideContextKey).(func(cmd *cobra.Command) *url.URL); ok {
		return override(cmd)
	}
	return fallback
}

func NewClient(cmd *cobra.Command) (*hydra.APIClient, *url.URL, error) {
	if f, ok := cmd.Context().Value(ClientContextKey).(func(cmd *cobra.Command) (*hydra.APIClient, *url.URL, error)); ok {
		return f(cmd)
	}

	hc, target, err := cmdx.NewClient(cmd)
	if err != nil {
		return nil, nil, errors.WithStack(err)
	}

	hc.Transport = &clientIDQueryTransport{next: hc.Transport}

	conf := hydra.NewConfiguration()
	conf.HTTPClient = hc
	conf.Servers = hydra.ServerConfigurations{{URL: target.String()}}
	return hydra.NewAPIClient(conf), target, nil
}

// clientIDQueryTransport rewrites admin client requests whose client ID
// needs escaping (for example a URL) from the path form
// /admin/clients/<percent-encoded id> to the query form
// /admin/clients/-?client_id=<id>, which proxies that reject an encoded
// slash in the path accept.
type clientIDQueryTransport struct {
	next http.RoundTripper
}

func (t *clientIDQueryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	next := t.next
	if next == nil {
		next = http.DefaultTransport
	}
	const marker = "/admin/clients/"
	escaped := req.URL.EscapedPath()
	idx := strings.Index(escaped, marker)
	if idx < 0 {
		return next.RoundTrip(req)
	}
	rest := escaped[idx+len(marker):]
	segment, suffix, _ := strings.Cut(rest, "/")
	id, err := url.PathUnescape(segment)
	if err != nil || id == "" || id == "-" || url.PathEscape(id) == id {
		return next.RoundTrip(req)
	}
	if req.URL.Query().Has("client_id") {
		return next.RoundTrip(req)
	}
	clone := req.Clone(req.Context())
	u := *req.URL
	path := escaped[:idx+len(marker)] + "-"
	if suffix != "" {
		path += "/" + suffix
	}
	u.Path = path
	u.RawPath = ""
	q := u.Query()
	q.Set("client_id", id)
	u.RawQuery = q.Encode()
	clone.URL = &u
	return next.RoundTrip(clone)
}
