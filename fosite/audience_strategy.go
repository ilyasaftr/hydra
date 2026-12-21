// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package fosite

import (
	"context"
	"net/url"
	"strings"

	"github.com/ory/x/errorsx"
)

type AudienceMatchingStrategy func(haystack []string, needle []string) error

// DefaultAudienceMatchingStrategy matches requested audiences against the
// audiences whitelisted for a client.
//
// An audience that is an absolute URL with a host may be whitelisted by a
// URL audience with the same scheme and host whose path is a path-segment
// prefix of the requested path, so whitelisting "https://api.example.com/v1"
// also allows "https://api.example.com/v1/users". Query, fragment and
// userinfo must match exactly (in practice: be absent).
//
// Any other audience value is opaque (for example a plain identifier or a
// URN) and is matched exactly, with no prefix matching: whitelisting "api"
// must not allow "api/admin" or "api/".
func DefaultAudienceMatchingStrategy(haystack []string, needle []string) error {
	if len(needle) == 0 {
		return nil
	}

	for _, n := range needle {
		var found bool
		for _, h := range haystack {
			if audienceMatches(h, n) {
				found = true
				break
			}
		}

		if !found {
			return errorsx.WithStack(ErrInvalidRequest.WithHintf("Requested audience '%s' has not been whitelisted by the OAuth 2.0 Client.", n))
		}
	}

	return nil
}

func audienceMatches(whitelisted, requested string) bool {
	if whitelisted == requested {
		return true
	}

	hu, herr := url.Parse(whitelisted)
	nu, nerr := url.Parse(requested)
	if herr != nil || nerr != nil {
		return false
	}

	// Opaque audiences (anything that is not an absolute URL with a host on
	// both sides) only match exactly, which was already checked above.
	if hu.Scheme == "" || hu.Host == "" || nu.Scheme == "" || nu.Host == "" {
		return false
	}

	if nu.Scheme != hu.Scheme || nu.Host != hu.Host ||
		nu.RawQuery != hu.RawQuery || nu.ForceQuery != hu.ForceQuery ||
		nu.Fragment != hu.Fragment ||
		(nu.User == nil) != (hu.User == nil) ||
		(nu.User != nil && nu.User.String() != hu.User.String()) {
		return false
	}

	// Compare escaped paths so an encoded slash (%2F) can not smuggle a
	// path segment past the prefix check.
	allowedPath := strings.TrimRight(hu.EscapedPath(), "/")
	requestedPath := nu.EscapedPath()
	return requestedPath == hu.EscapedPath() ||
		requestedPath == allowedPath ||
		strings.HasPrefix(requestedPath, allowedPath+"/")
}

// ExactAudienceMatchingStrategy does not assume that audiences are URIs, but compares strings as-is and
// does matching with exact string comparison. It requires that all strings in "needle" are present in
// "haystack". Use this strategy when your audience values are not URIs (e.g., you use client IDs for
// audience and they are UUIDs or random strings).
func ExactAudienceMatchingStrategy(haystack []string, needle []string) error {
	if len(needle) == 0 {
		return nil
	}

	for _, n := range needle {
		var found bool
		for _, h := range haystack {
			if n == h {
				found = true
			}
		}

		if !found {
			return errorsx.WithStack(ErrInvalidRequest.WithHintf(`Requested audience "%s" has not been whitelisted by the OAuth 2.0 Client.`, n))
		}
	}

	return nil
}

// GetAudiences allows audiences to be provided as repeated "audience" form parameter,
// or as a space-delimited "audience" form parameter if it is not repeated.
// RFC 8693 in section 2.1 specifies that multiple audience values should be multiple
// query parameters, while RFC 6749 says that that request parameter must not be included
// more than once (and thus why we use space-delimited value). This function tries to satisfy both.
// If "audience" form parameter is repeated, we do not split the value by space.
func GetAudiences(form url.Values) []string {
	audiences := form["audience"]
	if len(audiences) > 1 {
		return RemoveEmpty(audiences)
	} else if len(audiences) == 1 {
		return RemoveEmpty(strings.Split(audiences[0], " "))
	} else {
		return []string{}
	}
}

func (f *Fosite) validateAudience(ctx context.Context, request Requester) error {
	audience := GetAudiences(request.GetRequestForm())

	if err := f.Config.GetAudienceStrategy(ctx)(request.GetClient().GetAudience(), audience); err != nil {
		return err
	}

	request.SetRequestedAudience(audience)
	return nil
}
