// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package fosite

// DPoPJKTFormParameter is the form parameter that carries the DPoP key
// thumbprint a code is bound to. The thumbprint is the SHA-512 JWK
// thumbprint (draft-skokan-oauth-additional-hashes-04 jkt#S512),
// named by the accompanying dpop_jkt_method=S512 parameter. It is set by the client
// at authorization time (the authorization request for the code flow, the
// device authorization request for the device flow), persisted with the
// code session, and after a verified redemption copied by the server into
// the stored token request form so that introspection and refresh can
// retain the binding. Clients must not be trusted to set it on token
// requests; handlers overwrite it from the stored code request.
const DPoPJKTFormParameter = "dpop_jkt"

// DPoPJKTMethodFormParameter names the hash used for dpop_jkt
// (draft-skokan-oauth-additional-hashes-04). Only S512 is accepted.
const DPoPJKTMethodFormParameter = "dpop_jkt_method"

// DPoPJKTMethodS512 is the only dpop_jkt_method value accepted.
const DPoPJKTMethodS512 = "S512"

// DPoPConfirmationMember is the cnf member carrying the SHA-512
// DPoP key thumbprint (draft-skokan-oauth-additional-hashes-04).
const DPoPConfirmationMember = "jkt#S512"

// DeviceInitiationIPFormParameter is a server-stamped form value on a
// device authorization request: the IP address the device authorization
// request was initiated from, recorded by the device endpoint (never
// trusted from the client; the endpoint overwrites or deletes any
// client-supplied value). It is persisted with the device code session
// so the consent screen can show where the sign-in was started, which
// is the context a user needs to spot a phished device code. It must
// never be copied into token sessions or claims.
const DeviceInitiationIPFormParameter = "klawu_device_initiation_ip"

// SetDPoPConfirmation records the DPoP confirmation claim (cnf jkt#S512, RFC 9449
// section 6) in the session extra claims, if the session supports them.
func SetDPoPConfirmation(session Session, jkt string) {
	if session == nil || jkt == "" {
		return
	}
	if s, ok := session.(ExtraClaimsSession); ok {
		if claims := s.GetExtraClaims(); claims != nil {
			claims["cnf"] = map[string]interface{}{DPoPConfirmationMember: jkt}
		}
	}
}

// DPoPConfirmationJKT returns the cnf jkt#S512 value recorded in the session extra
// claims, or "" if there is none.
func DPoPConfirmationJKT(session Session) string {
	if session == nil {
		return ""
	}
	s, ok := session.(ExtraClaimsSession)
	if !ok {
		return ""
	}
	switch cnf := s.GetExtraClaims()["cnf"].(type) {
	case map[string]interface{}:
		jkt, _ := cnf[DPoPConfirmationMember].(string)
		return jkt
	case map[string]string:
		return cnf[DPoPConfirmationMember]
	}
	return ""
}

// DPoPBoundJKT returns the thumbprint of the DPoP key a requester is
// bound to, or "" if it is not bound. The stored dpop_jkt form value is
// authoritative; the session cnf jkt#S512 extra claim is the fallback for
// tokens issued before the form value was persisted.
func DPoPBoundJKT(requester Requester) string {
	if requester == nil {
		return ""
	}
	if jkt := requester.GetRequestForm().Get(DPoPJKTFormParameter); jkt != "" {
		return jkt
	}
	return DPoPConfirmationJKT(requester.GetSession())
}

// AccessTokenType returns the token_type for a token issued to
// requester: "DPoP" for a DPoP-bound token (RFC 9449 section 5), and
// the existing "bearer" label for an unbound token.
func AccessTokenType(requester Requester) string {
	if DPoPBoundJKT(requester) != "" {
		return DPoPAccessToken
	}
	return BearerAccessToken
}
