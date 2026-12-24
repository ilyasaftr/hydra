// Copyright © 2022 Ory Corp
// SPDX-License-Identifier: Apache-2.0

// CNSA-2.0-aligned e2e harness: Hydra signs and accepts ML-DSA-87 only, so
// the Cypress harness signs JWT-bearer assertions with ML-DSA-87 (pure,
// empty context, RFC 9964 AKP JWK) instead of RS256.
// Pinned to @noble/post-quantum 0.4.1 in the root package.json: Cypress 9
// webpack 4 cannot parse the optional-chaining syntax in newer
// @noble/hashes. Harness only; the oauth2-client uses current noble.
const { ml_dsa87 } = require("@noble/post-quantum/ml-dsa.js")

const base64UrlEncode = (bytes) => {
  let binary = ""
  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte)
  })
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

const encodeJson = (value) =>
  base64UrlEncode(new TextEncoder().encode(JSON.stringify(value)))

const generateMlDsa87KeyPair = () => ml_dsa87.keygen()

const mlDsa87PublicJwk = (publicKey, kid) => ({
  use: "sig",
  kty: "AKP",
  kid,
  alg: "ML-DSA-87",
  pub: base64UrlEncode(publicKey),
})

// Sign a JWT with ML-DSA-87. The third argument is accepted for call-site
// compatibility with the old jsonwebtoken usage and ignored: the algorithm
// is always ML-DSA-87 and no iat claim is added implicitly.
const signMlDsaJwt = (payload, secretKey) => {
  const signingInput =
    encodeJson({ alg: "ML-DSA-87", typ: "JWT", kid: "token-service-key" }) +
    "." +
    encodeJson(payload)
  const signature = ml_dsa87.sign(
    secretKey,
    new TextEncoder().encode(signingInput),
  )
  return signingInput + "." + base64UrlEncode(signature)
}

module.exports = { generateMlDsa87KeyPair, mlDsa87PublicJwk, signMlDsaJwt }
