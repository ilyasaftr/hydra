# ID-token signing algorithms: RP readiness gate and rotation runbook

Hydra signs ID tokens (and back-channel logout tokens) per relying
party, not with one global algorithm. This is the crypto-agility
mechanism that lets a post-quantum algorithm roll out without
breaking third-party clients whose JOSE library cannot verify it
yet.

## How the algorithm is resolved

For every ID token, in order:

1. The client's advertised `id_token_signed_response_alg` client
   metadata (OpenID Connect Dynamic Client Registration) wins.
2. A client that advertised nothing gets
   `oauth2.id_token_signing.default_algorithm` (default `RS256`,
   the registration-spec default).
3. The resolved algorithm must be in
   `oauth2.id_token_signing.allowed_algorithms` (the operator
   allowlist). If it is not, issuance **fails closed**; Hydra
   never silently substitutes a different algorithm.
4. The **newest private key with that algorithm** in the `openid`
   key set signs (keys are ordered `created_at DESC`). If the set
   has no key for the algorithm, issuance fails closed. The
   token `kid` always names the key that actually signed.

Discovery (`/.well-known/openid-configuration`) advertises
`id_token_signing_alg_values_supported` as the intersection of
the allowlist with the algorithms that have a signing key, so an
algorithm is only promised when it can actually be issued.

Signed userinfo responses follow the client's
`userinfo_signed_response_alg` the same way: newest key for that
algorithm, fail closed when there is none.

## Rolling out ML-DSA-44 to a relying party

1. Create the key first, keeping the existing RS256 key in the
   set for everyone else:
   `POST /admin/keys/openid` with `{"alg": "ML-DSA-44"}`
   (or `hydra create jwk --alg ML-DSA-44`).
2. Confirm discovery now lists both `RS256` and `ML-DSA-44`, and
   `/.well-known/jwks.json` publishes both public keys.
3. Set `id_token_signed_response_alg: "ML-DSA-44"` on the client
   (admin API or dynamic registration) once the relying party
   confirms its JOSE stack verifies AKP/ML-DSA-44 (RFC 9964).
   That client, and only that client, starts receiving ML-DSA-44
   ID tokens. Clients that advertised nothing keep getting the
   default.
4. Verify with a real login for that client: the ID token header
   is `{"alg": "ML-DSA-44", "kid": "<new key id>"}` and verifies
   against the JWKS. Repeat per relying party.

## Rotating a key within an algorithm (newest-signs)

1. Create a new key with the same algorithm in the `openid` set.
   It immediately becomes the signing key for that algorithm;
   the previous key stays in the JWKS for verification.
2. Wait at least the maximum ID-token lifespan (plus clock skew)
   so every token signed by the old key has expired.
3. Delete the old key (`DELETE /admin/keys/openid/{kid}`).
   Deleting it earlier makes still-valid tokens unverifiable.

## Retiring an algorithm

1. Move every client that advertises the algorithm to its
   replacement, and change `default_algorithm` if it names the
   retiring algorithm.
2. Remove the algorithm from
   `oauth2.id_token_signing.allowed_algorithms` and restart.
   Any client still advertising it now fails closed at issuance,
   which is the intended tripwire, and discovery stops
   advertising it.
3. After the maximum ID-token lifespan, delete the algorithm's
   keys from the `openid` set.

Removing `RS256` from the allowlist (and deleting the RSA key)
is the final flip once every relying party advertises a
post-quantum algorithm; until then RS256 remains the default for
clients that advertised nothing.

## Failure modes

- `ID token signing algorithm "X" is not allowed ...`: the
  client advertised (or the default resolves to) an algorithm
  outside the allowlist. Fix the client metadata or the
  allowlist; do not expect a fallback signature.
- `No signing key for algorithm "X" exists in set "openid"`:
  the algorithm is allowed/advertised but no key was created.
  Create the key (step 1 above) or remove the algorithm from
  the allowlist.
