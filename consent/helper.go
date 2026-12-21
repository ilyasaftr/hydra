// Copyright © 2022 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package consent

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/ory/hydra/v2/client"
	"github.com/ory/hydra/v2/fosite"
)

func sanitizeClientFromRequest(ar fosite.AuthorizeRequester) *client.Client {
	return sanitizeClient(ar.GetClient().(*client.Client))
}

func sanitizeClient(c *client.Client) *client.Client {
	cc := new(client.Client)
	// Remove the hashed secret here
	*cc = *c
	cc.Secret = ""
	return cc
}

func matchScopes(scopeStrategy fosite.ScopeStrategy, grantedScope, requestedScope []string) bool {
	for _, scope := range requestedScope {
		if !scopeStrategy(grantedScope, scope) {
			return false
		}
	}
	return true
}

func caseInsensitiveFilterParam(q url.Values, key string) url.Values {
	query := url.Values{}
	key = strings.ToLower(key)
	for k, vs := range q {
		if key == strings.ToLower(k) {
			query.Set(k, "****")
		} else {
			for _, v := range vs {
				query.Add(k, v)
			}
		}
	}
	return query
}

// matchAudiences reports whether every requested audience was part of the
// previously granted (remembered) consent. Audience values are compared
// exactly: a remembered consent for one audience must never silently cover a
// different or wider audience.
func matchAudiences(grantedAudience, requestedAudience []string) bool {
	for _, audience := range requestedAudience {
		if !slices.Contains(grantedAudience, audience) {
			return false
		}
	}
	return true
}

// consentVerifierClientMatches binds a consent verifier to the client of the
// authorization request that is redeeming it. expectedClientID must come from
// the parsed authorization request (or, for the device flow, the validated
// client), never from a single attacker-controlled query parameter: a request
// can carry one client_id in the query string and a different one in the POST
// body, and the body value is what the authorization request is built from.
// Any client_id value present in the query or form that disagrees with the
// flow client is therefore a mismatch.
func consentVerifierClientMatches(flowClientID, expectedClientID string, r *http.Request) bool {
	if flowClientID == "" || expectedClientID == "" || flowClientID != expectedClientID {
		return false
	}
	for _, values := range []url.Values{r.URL.Query(), r.Form} {
		for _, clientID := range values["client_id"] {
			if clientID != flowClientID {
				return false
			}
		}
	}
	return true
}
