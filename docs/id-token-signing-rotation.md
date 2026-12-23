# ID-token signing: ML-DSA-87 only, rotation runbook

Hydra signs ID tokens, back-channel logout tokens, userinfo responses, and JWT
access tokens with ML-DSA-87 (pure, JOSE alg `ML-DSA-87`) only, per the
CNSA-2.0-aligned profile. There is no classical or middle-tier ML-DSA fallback:
clients advertising any other `id_token_signed_response_alg` or
`userinfo_signed_response_alg` fail closed at registration or issuance, and
userinfo is always a signed JWT (`application/jwt`), never unsigned.

## How the algorithm is resolved

1. The resolved algorithm is always `ML-DSA-87`.
   `oauth2.id_token_signing.allowed_algorithms` and
   `oauth2.id_token_signing.default_algorithm` accept only `ML-DSA-87`; any
   other configured value fails closed.
2. The newest private ML-DSA-87 key in the `openid` key set signs (keys are
   ordered `created_at DESC`). A fresh set auto-generates an ML-DSA-87 key;
   stale classical keys in the set never sign and should be deleted by the
   operator. The token `kid` always names the key that actually signed.

Discovery (`/.well-known/openid-configuration`) advertises
`id_token_signing_alg_values_supported: ["ML-DSA-87"]` only when an ML-DSA-87
signing key exists, so the algorithm is only promised when it can actually be
issued.

## Rolling out to a relying party

1. Create the key if the set has none: `POST /admin/keys/openid` with
   `{"alg": "ML-DSA-87"}` (or `hydra create jwk --alg ML-DSA-87`).
2. Confirm discovery lists `ML-DSA-87` and `/.well-known/jwks.json` publishes
   the AKP public key.
3. The relying party must verify AKP/ML-DSA-87 (RFC 9964). Set
   `id_token_signed_response_alg: "ML-DSA-87"` on the client, or omit it; any
   other value is rejected.
4. Verify with a real login: the ID token header is
   `{"alg": "ML-DSA-87", "kid": "<key id>"}` and verifies against the JWKS.

## Rotating a key (newest-signs)

1. Create a new ML-DSA-87 key in the `openid` set. It immediately becomes the
   signing key; the previous key stays in the JWKS for verification.
2. Wait at least the maximum ID-token lifespan (plus clock skew) so every token
   signed by the old key has expired.
3. Delete the old key (`DELETE /admin/keys/openid/{kid}`). Deleting it earlier
   makes still-valid tokens unverifiable.

## Failure modes

- `ID token signing algorithm "X" is not allowed ...`: the client advertised, or
  config names, an algorithm other than ML-DSA-87. Fix the client metadata or
  config; there is no fallback signature.
- `No signing key for algorithm "ML-DSA-87" exists in set "openid"`: create the
  key (step 1 above).
