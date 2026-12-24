// Copyright © 2022 Ory Corp
// SPDX-License-Identifier: Apache-2.0

// CNSA-2.0-aligned e2e harness: Hydra signs ID/access/logout tokens with
// ML-DSA-87 only (pure, empty context, RFC 9964 AKP JWK). Verify them with
// @noble/post-quantum instead of jsonwebtoken/jwks-rsa, which only handle
// classical algorithms and crashed this client on AKP keys.
const { ml_dsa87 } = require("@noble/post-quantum/ml-dsa.js")

const decodeJsonPart = (part) =>
  JSON.parse(Buffer.from(part, "base64url").toString("utf8"))

// verifyMlDsaJwt verifies a compact JWS against a JWKS document and returns
// its claims. Only alg=ML-DSA-87 with an AKP key is accepted.
const verifyMlDsaJwt = (token, jwks) => {
  const parts = String(token).split(".")
  if (parts.length !== 3) {
    throw new Error("token is not a compact JWS")
  }
  const header = decodeJsonPart(parts[0])
  if (header.alg !== "ML-DSA-87") {
    throw new Error("unexpected signature algorithm " + header.alg)
  }
  const key = (jwks.keys || []).find(
    (candidate) =>
      candidate.kid === header.kid &&
      candidate.kty === "AKP" &&
      candidate.alg === "ML-DSA-87" &&
      candidate.pub,
  )
  if (!key) {
    throw new Error("no ML-DSA-87 AKP key for kid " + header.kid)
  }
  const valid = ml_dsa87.verify(
    Buffer.from(parts[2], "base64url"),
    new TextEncoder().encode(parts[0] + "." + parts[1]),
    Buffer.from(key.pub, "base64url"),
  )
  if (!valid) {
    throw new Error("ML-DSA-87 signature verification failed")
  }
  const claims = decodeJsonPart(parts[1])
  const now = Math.floor(Date.now() / 1000)
  if (claims.exp && claims.exp < now) {
    throw new Error("token is expired")
  }
  if (claims.nbf && claims.nbf > now) {
    throw new Error("token is not yet valid")
  }
  return claims
}

module.exports = { verifyMlDsaJwt }
