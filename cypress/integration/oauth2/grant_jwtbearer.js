// Copyright © 2022 Ory Corp
// SPDX-License-Identifier: Apache-2.0

import {
  createClient,
  createGrant,
  deleteClients,
  deleteGrants,
  prng,
} from "../../helpers"

const dayjs = require("dayjs")
const isBetween = require("dayjs/plugin/isBetween")
const utc = require("dayjs/plugin/utc")
dayjs.extend(utc)
dayjs.extend(isBetween)

const {
  generateMlDsa87KeyPair,
  mlDsa87PublicJwk,
  signMlDsaJwt,
} = require("../../helpers/mldsa")

let testPublicJwk
let testSecretKey
let invalidTestSecretKey
const initTestKeyPairs = async () => {
  const keys = generateMlDsa87KeyPair()
  testPublicJwk = mlDsa87PublicJwk(keys.publicKey, "token-service-key")
  testSecretKey = keys.secretKey

  // create another key pair to test invalid signatures
  invalidTestSecretKey = generateMlDsa87KeyPair().secretKey
}

const accessTokenStrategies = ["opaque", "jwt"]

accessTokenStrategies.forEach((accessTokenStrategy) => {
  describe("access_token_strategy=" + accessTokenStrategy, function () {
    describe("The OAuth 2.0 JWT Bearer (RFC 7523) Grant", function () {
      beforeEach(() => {
        deleteGrants()
        deleteClients()
      })

      before(() => {
        return cy.wrap(initTestKeyPairs())
      })

      const tokenUrl = `${Cypress.env("public_url")}/oauth2/token`

      const nc = () => ({
        client_secret: prng(),
        scope: "foo openid offline_access",
        grant_types: ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
        token_endpoint_auth_method: "client_secret_post",
        response_types: ["token"],
        access_token_strategy: accessTokenStrategy,
      })

      const gr = (subject) => ({
        issuer: prng(),
        subject: subject,
        allow_any_subject: subject === "",
        scope: ["foo", "openid", "offline_access"],
        jwk: testPublicJwk,
        expires_at: dayjs()
          .utc()
          .add(1, "year")
          .set("millisecond", 0)
          .toISOString(),
      })

      const jwtAssertion = (grant, override) => {
        const assert = {
          jti: prng(),
          iss: grant.issuer,
          sub: grant.subject,
          aud: tokenUrl,
          exp: dayjs().utc().add(2, "minute").set("millisecond", 0).unix(),
          iat: dayjs().utc().subtract(2, "minute").set("millisecond", 0).unix(),
        }
        return { ...assert, ...override }
      }

      it("should return an Access Token when given client credentials and a signed JWT assertion", function () {
        createClient(nc()).then((client) => {
          const grant = gr(prng())
          createGrant(grant)

          const assertion = signMlDsaJwt(jwtAssertion(grant), testSecretKey, {
            algorithm: "ML-DSA-87",
          })

          cy.request({
            method: "POST",
            url: tokenUrl,
            form: true,
            body: {
              grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
              assertion: assertion,
              scope: client.scope,
              client_secret: client.client_secret,
              client_id: client.client_id,
            },
          })
            .its("body")
            .then((body) => {
              const { access_token, expires_in, scope, token_type } = body

              expect(access_token).to.not.be.empty
              expect(expires_in).to.not.be.undefined
              expect(scope).to.not.be.empty
              expect(token_type).to.not.be.empty
            })
        })
      })

      it("should return an Error (400) when not given client credentials", function () {
        createClient(nc()).then((client) => {
          const grant = gr(prng())
          createGrant(grant)

          const assertion = signMlDsaJwt(jwtAssertion(grant), testSecretKey, {
            algorithm: "ML-DSA-87",
          })

          cy.request({
            method: "POST",
            url: tokenUrl,
            form: true,
            body: {
              grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
              assertion: assertion,
              scope: client.scope,
            },
            failOnStatusCode: false,
          })
            .its("status")
            .then((status) => {
              expect(status).to.be.equal(400)
            })
        })
      })

      it("should return an Error (400) when given client credentials and a JWT assertion without a jti", function () {
        createClient(nc()).then((client) => {
          const grant = gr(prng())
          createGrant(grant)

          var ja = jwtAssertion(grant)
          delete ja["jti"]
          const assertion = signMlDsaJwt(ja, testSecretKey, {
            algorithm: "ML-DSA-87",
          })

          // first token request should work fine
          cy.request({
            method: "POST",
            url: tokenUrl,
            form: true,
            body: {
              grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
              assertion: assertion,
              scope: client.scope,
              client_secret: client.client_secret,
              client_id: client.client_id,
            },
            failOnStatusCode: false,
          })
            .its("status")
            .then((status) => {
              expect(status).to.be.equal(400)
            })
        })
      })

      it("should return an Error (400) when given client credentials and a JWT assertion with a duplicated jti", function () {
        createClient(nc()).then((client) => {
          const grant = gr(prng())
          createGrant(grant)

          const jwt1 = jwtAssertion(grant)
          const assertion1 = signMlDsaJwt(jwt1, testSecretKey, {
            algorithm: "ML-DSA-87",
          })

          // first token request should work fine
          cy.request({
            method: "POST",
            url: tokenUrl,
            form: true,
            body: {
              grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
              assertion: assertion1,
              scope: client.scope,
              client_secret: client.client_secret,
              client_id: client.client_id,
            },
          })
            .its("body")
            .then((body) => {
              const { access_token, expires_in, scope, token_type } = body

              expect(access_token).to.not.be.empty
              expect(expires_in).to.not.be.undefined
              expect(scope).to.not.be.empty
              expect(token_type).to.not.be.empty
            })

          const assertion2 = signMlDsaJwt(
            jwtAssertion(grant, { jti: jwt1["jti"] }),
            testSecretKey,
            { algorithm: "ML-DSA-87" },
          )

          // the second should fail
          cy.request({
            method: "POST",
            url: tokenUrl,
            form: true,
            body: {
              grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
              assertion: assertion2,
              scope: client.scope,
              client_secret: client.client_secret,
              client_id: client.client_id,
            },
            failOnStatusCode: false,
          })
            .its("status")
            .then((status) => {
              expect(status).to.be.equal(400)
            })
        })
      })

      it("should return an Error (400) when given client credentials and a JWT assertion without an iat", function () {
        createClient(nc()).then((client) => {
          const grant = gr(prng())
          createGrant(grant)

          var ja = jwtAssertion(grant)
          delete ja["iat"]
          const assertion = signMlDsaJwt(ja, testSecretKey, {
            algorithm: "ML-DSA-87",
            noTimestamp: true,
          })

          // first token request should work fine
          cy.request({
            method: "POST",
            url: tokenUrl,
            form: true,
            body: {
              grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
              assertion: assertion,
              scope: client.scope,
              client_secret: client.client_secret,
              client_id: client.client_id,
            },
            failOnStatusCode: false,
          })
            .its("status")
            .then((status) => {
              expect(status).to.be.equal(400)
            })
        })
      })

      it("should return an Error (400) when given client credentials and a JWT assertion with an invalid signature", function () {
        createClient(nc()).then((client) => {
          const grant = gr(prng())
          createGrant(grant)

          const assertion = signMlDsaJwt(
            jwtAssertion(grant),
            invalidTestSecretKey,
            {
              algorithm: "ML-DSA-87",
            },
          )

          cy.request({
            method: "POST",
            url: tokenUrl,
            form: true,
            body: {
              grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
              assertion: assertion,
              scope: client.scope,
              client_secret: client.client_secret,
              client_id: client.client_id,
            },
            failOnStatusCode: false,
          })
            .its("status")
            .then((status) => {
              expect(status).to.be.equal(400)
            })
        })
      })

      it("should return an Error (400) when given client credentials and a JWT assertion with an invalid subject", function () {
        createClient(nc()).then((client) => {
          const grant = gr(prng())
          createGrant(grant)

          const assertion = signMlDsaJwt(
            jwtAssertion(grant, { sub: "invalid_subject" }),
            testSecretKey,
            { algorithm: "ML-DSA-87" },
          )

          cy.request({
            method: "POST",
            url: tokenUrl,
            form: true,
            body: {
              grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
              assertion: assertion,
              scope: client.scope,
              client_secret: client.client_secret,
              client_id: client.client_id,
            },
            failOnStatusCode: false,
          })
            .its("status")
            .then((status) => {
              expect(status).to.be.equal(400)
            })
        })
      })

      it("should return an Access Token when given client credentials and a JWT assertion with any subject", function () {
        createClient(nc()).then((client) => {
          const grant = gr("") // allow any subject
          createGrant(grant)

          const assertion = signMlDsaJwt(
            jwtAssertion(grant, { sub: "any-subject-is-valid" }),
            testSecretKey,
            {
              algorithm: "ML-DSA-87",
            },
          )

          cy.request({
            method: "POST",
            url: tokenUrl,
            form: true,
            body: {
              grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
              assertion: assertion,
              scope: client.scope,
              client_secret: client.client_secret,
              client_id: client.client_id,
            },
          })
            .its("body")
            .then((body) => {
              const { access_token, expires_in, scope, token_type } = body

              expect(access_token).to.not.be.empty
              expect(expires_in).to.not.be.undefined
              expect(scope).to.not.be.empty
              expect(token_type).to.not.be.empty
            })
        })
      })

      it("should return an Error (400) when given client credentials and a JWT assertion with an invalid issuer", function () {
        createClient(nc()).then((client) => {
          const grant = gr(prng())
          createGrant(grant)

          const assertion = signMlDsaJwt(
            jwtAssertion(grant, { iss: "invalid_issuer" }),
            testSecretKey,
            { algorithm: "ML-DSA-87" },
          )

          cy.request({
            method: "POST",
            url: tokenUrl,
            form: true,
            body: {
              grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
              assertion: assertion,
              scope: client.scope,
              client_secret: client.client_secret,
              client_id: client.client_id,
            },
            failOnStatusCode: false,
          })
            .its("status")
            .then((status) => {
              expect(status).to.be.equal(400)
            })
        })
      })

      it("should return an Error (400) when given client credentials and a JWT assertion with an invalid audience", function () {
        createClient(nc()).then((client) => {
          const grant = gr(prng())
          createGrant(grant)

          const assertion = signMlDsaJwt(
            jwtAssertion(grant, { aud: "invalid_audience" }),
            testSecretKey,
            { algorithm: "ML-DSA-87" },
          )

          cy.request({
            method: "POST",
            url: tokenUrl,
            form: true,
            body: {
              grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
              assertion: assertion,
              scope: client.scope,
              client_secret: client.client_secret,
              client_id: client.client_id,
            },
            failOnStatusCode: false,
          })
            .its("status")
            .then((status) => {
              expect(status).to.be.equal(400)
            })
        })
      })

      it("should return an Error (400) when given client credentials and a JWT assertion with an expired date", function () {
        createClient(nc()).then((client) => {
          const grant = gr(prng())
          createGrant(grant)

          const assertion = signMlDsaJwt(
            jwtAssertion(grant, {
              exp: dayjs()
                .utc()
                .subtract(1, "minute")
                .set("millisecond", 0)
                .unix(),
            }),
            testSecretKey,
            { algorithm: "ML-DSA-87" },
          )

          cy.request({
            method: "POST",
            url: tokenUrl,
            form: true,
            body: {
              grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
              assertion: assertion,
              scope: client.scope,
              client_secret: client.client_secret,
              client_id: client.client_id,
            },
            failOnStatusCode: false,
          })
            .its("status")
            .then((status) => {
              expect(status).to.be.equal(400)
            })
        })
      })

      it("should return an Error (400) when given client credentials and a JWT assertion with a nbf that is still not valid", function () {
        createClient(nc()).then((client) => {
          const grant = gr(prng())
          createGrant(grant)

          const assertion = signMlDsaJwt(
            jwtAssertion(grant, {
              nbf: dayjs().utc().add(1, "minute").set("millisecond", 0).unix(),
            }),
            testSecretKey,
            { algorithm: "ML-DSA-87" },
          )

          cy.request({
            method: "POST",
            url: tokenUrl,
            form: true,
            body: {
              grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
              assertion: assertion,
              scope: client.scope,
              client_secret: client.client_secret,
              client_id: client.client_id,
            },
            failOnStatusCode: false,
          })
            .its("status")
            .then((status) => {
              expect(status).to.be.equal(400)
            })
        })
      })

      it("should return an Access Token when given client credentials and a JWT assertion with a nbf that is valid", function () {
        createClient(nc()).then((client) => {
          const grant = gr(prng())
          createGrant(grant)

          const assertion = signMlDsaJwt(
            jwtAssertion(grant, {
              nbf: dayjs()
                .utc()
                .subtract(1, "minute")
                .set("millisecond", 0)
                .unix(),
            }),
            testSecretKey,
            { algorithm: "ML-DSA-87" },
          )

          cy.request({
            method: "POST",
            url: tokenUrl,
            form: true,
            body: {
              grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
              assertion: assertion,
              scope: client.scope,
              client_secret: client.client_secret,
              client_id: client.client_id,
            },
          })
            .its("body")
            .then((body) => {
              const { access_token, expires_in, scope, token_type } = body

              expect(access_token).to.not.be.empty
              expect(expires_in).to.not.be.undefined
              expect(scope).to.not.be.empty
              expect(token_type).to.not.be.empty
            })
        })
      })
    })
  })
})
