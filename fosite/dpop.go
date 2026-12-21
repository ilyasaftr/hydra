// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package fosite

// DPoPJKTFormParameter is the form parameter that carries the DPoP key
// thumbprint (RFC 9449 "jkt") a code is bound to. It is set by the client
// at authorization time (the authorization request for the code flow, the
// device authorization request for the device flow), persisted with the
// code session, and after a verified redemption copied by the server into
// the stored token request form so that introspection and refresh can
// retain the binding. Clients must not be trusted to set it on token
// requests; handlers overwrite it from the stored code request.
const DPoPJKTFormParameter = "dpop_jkt"

// SetDPoPConfirmation records the DPoP confirmation claim (cnf.jkt, RFC 9449
// section 6) in the session extra claims, if the session supports them.
func SetDPoPConfirmation(session Session, jkt string) {
	if session == nil || jkt == "" {
		return
	}
	if s, ok := session.(ExtraClaimsSession); ok {
		s.GetExtraClaims()["cnf"] = map[string]interface{}{"jkt": jkt}
	}
}

// DPoPConfirmationJKT returns the cnf.jkt value recorded in the session extra
// claims, or "" if there is none.
func DPoPConfirmationJKT(session Session) string {
	if session == nil {
		return ""
	}
	s, ok := session.(ExtraClaimsSession)
	if !ok {
		return ""
	}
	cnf, ok := s.GetExtraClaims()["cnf"].(map[string]interface{})
	if !ok {
		return ""
	}
	jkt, _ := cnf["jkt"].(string)
	return jkt
}
