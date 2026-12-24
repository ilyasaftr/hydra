// Copyright © 2022 Ory Corp
// SPDX-License-Identifier: Apache-2.0

const express = require("express")
const session = require("express-session")
const uuid = require("node-uuid")
const oauth2 = require("simple-oauth2")
// Use Node's built-in fetch (undici) rather than node-fetch@2. node-fetch@2 is
// unmaintained and throws ERR_STREAM_PREMATURE_CLOSE while reading larger
// "Connection: close" response bodies on recent Node versions, which made the
// device-flow e2e tests (the largest responses: JWT access token + ID token)
// fail whenever CI's floating Node 24.x landed on an affected patch release.
const ew = require("express-winston")
const winston = require("winston")
const { Issuer } = require("openid-client")
const { URLSearchParams } = require("url")
const bodyParser = require("body-parser")
const { verifyMlDsaJwt } = require("./mldsa")

const app = express()

app.use(bodyParser.urlencoded({ extended: true }))

const blacklistedSid = []

const isStatusOk = async (res) => {
  if (res.ok) {
    return res
  }
  // Surface the server's actual status and body so failures are diagnosable.
  // (The original code read res.statusCode, which is undefined on a fetch
  // Response — it exposes res.status — producing the opaque "status code
  // undefined".) Tag it so requestJson does not retry a definitive HTTP error.
  const body = await res.text().catch(() => "")
  const err = new Error(
    `Received unexpected status code ${res.status}: ${body}`,
  )
  err.isHttpStatus = true
  throw err
}

// requestJson fetches a URL, verifies the status, and reads the JSON body,
// retrying transient failures. The body read is inside the retry on purpose: a
// connection can be closed before the full body is delivered, which surfaces as
// a "Premature close" while reading the body rather than as a failure of the
// fetch() call itself. Definitive HTTP error responses are not retried.
const requestJson = async (url, opts, attempts = 4) => {
  let lastErr
  for (let i = 0; i < attempts; i++) {
    try {
      const res = await isStatusOk(await fetch(url, opts))
      return await res.json()
    } catch (err) {
      lastErr = err
      if (err.isHttpStatus) {
        break
      }
    }
  }
  throw lastErr
}

const config = {
  url: process.env.AUTHORIZATION_SERVER_URL || "http://127.0.0.1:5004/",
  public: process.env.PUBLIC_URL || "http://127.0.0.1:5004/",
  admin: process.env.ADMIN_URL || "http://127.0.0.1:5001/",
  port: parseInt(process.env.PORT) || 5003,
}

// Fetch Hydra JWKS and verify an ML-DSA-87 token (ID, JWT access, or
// back-channel logout token) against it.
const verifyToken = async (token) => {
  const jwks = await requestJson(
    new URL("/.well-known/jwks.json", config.public).toString(),
  )
  return verifyMlDsaJwt(token, jwks)
}

const redirect_uri = `http://127.0.0.1:${config.port}`

app.use(
  ew.logger({
    transports: [new winston.transports.Console()],
    format: winston.format.combine(
      winston.format.colorize(),
      winston.format.simple(),
    ),
  }),
)

app.use(
  session({
    secret: "804cd9c9-b447-4df0-b9f0-3126893d3a8e",
    resave: false,
    saveUninitialized: true,
    cookie: {
      secure: false,
      httpOnly: true,
    },
  }),
)

const nc = (req) =>
  Issuer.discover(config.public).then((issuer) => {
    // This is necessary when working with docker...
    issuer.metadata.token_endpoint = new URL(
      "/oauth2/token",
      config.public,
    ).toString()
    issuer.metadata.jwks_uri = new URL(
      "/.well-known/jwks.json",
      config.public,
    ).toString()
    issuer.metadata.revocation_endpoint = new URL(
      "/oauth2/revoke",
      config.public,
    ).toString()
    issuer.metadata.introspection_endpoint = new URL(
      "/oauth2/introspect",
      config.admin,
    ).toString()

    return Promise.resolve(
      new issuer.Client({
        ...issuer.metadata,
        ...req.session.oidc_credentials,
      }),
    )
  })

app.get("/oauth2/code", async (req, res) => {
  const credentials = {
    client: {
      id: req.query.client_id,
      secret: req.query.client_secret,
    },
    auth: {
      tokenHost: config.public,
      authorizeHost: config.url,
      tokenPath: "/oauth2/token",
      authorizePath: "/oauth2/auth",
    },
  }

  const state = uuid.v4()
  const scope = req.query.scope || ""

  req.session.credentials = credentials
  req.session.state = state
  req.session.scope = scope.split(" ")

  res.redirect(
    oauth2.create(credentials).authorizationCode.authorizeURL({
      redirect_uri: `${redirect_uri}/oauth2/callback`,
      scope,
      state,
    }),
  )
})

app.get("/oauth2/callback", async (req, res) => {
  if (req.query.error) {
    res.send(JSON.stringify(Object.assign({ result: "error" }, req.query)))
    return
  }

  if (req.query.state !== req.session.state) {
    res.send(JSON.stringify({ result: "error", error: "states mismatch" }))
    return
  }

  if (!req.query.code) {
    res.send(JSON.stringify({ result: "error", error: "no code given" }))
    return
  }

  oauth2
    .create(req.session.credentials)
    .authorizationCode.getToken({
      redirect_uri: `${redirect_uri}/oauth2/callback`,
      scope: req.session.scope,
      code: req.query.code,
    })
    .then((token) => {
      req.session.oauth2_flow = { token } // code returns {access_token} because why not...
      res.send({ result: "success", token })
    })
    .catch((err) => {
      if (err.data.payload) {
        res.send(JSON.stringify(err.data.payload))
        return
      }
      res.send(JSON.stringify({ error: err.toString() }))
    })
})

app.get("/oauth2/device", async (req, res) => {
  const client = {
    id: req.query.client_id,
    secret: req.query.client_secret,
  }

  const state = uuid.v4()
  const scope = req.query.scope || ""

  req.session.client = client
  req.session.scope = scope.split(" ")

  const params = new URLSearchParams()
  params.append("client_id", req.query.client_id)
  params.append("scope", scope)

  let headers = new Headers()
  headers.set(
    "Authorization",
    "Basic " +
      Buffer.from(req.query.client_id + ":" + req.query.client_secret).toString(
        "base64",
      ),
  )

  requestJson(new URL("/oauth2/device/auth", config.public).toString(), {
    method: "POST",
    body: params,
    headers: headers,
  })
    .then((body) => {
      // Store the device_code to use after authentication to get the tokens
      req.session.device_code = body?.device_code
      res.redirect(body?.verification_uri_complete)
    })
    .catch((err) => {
      console.error("device authorization request failed:", err)
      res.send(JSON.stringify({ error: err.toString() }))
    })
})

app.get("/oauth2/device/success", async (req, res) => {
  const clientId = req.session?.client?.id
  const clientSecret = req.session?.client?.secret

  if (clientId === undefined || clientSecret === undefined) {
    res.send(
      JSON.stringify({
        result: "error",
        error: "no client credentials in session",
      }),
    )
    return
  }

  const params = new URLSearchParams()
  params.append("client_id", clientId)
  params.append("device_code", req.session?.device_code)
  params.append("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
  let headers = new Headers()
  headers.set(
    "Authorization",
    "Basic " + Buffer.from(clientId + ":" + clientSecret).toString("base64"),
  )

  requestJson(new URL("/oauth2/token", config.public).toString(), {
    method: "POST",
    body: params,
    headers: headers,
  })
    .then((data) => {
      res.send({ result: "success", token: data })
    })
    .catch((err) => {
      // Log server-side so the real failure lands in oauth2-client.e2e.log,
      // which CI dumps on failure. Otherwise the only signal is the test reading
      // an undefined token, which hides what actually went wrong.
      console.error("device token exchange failed:", err)
      res.send(JSON.stringify({ error: err.toString() }))
    })
})

app.get("/oauth2/refresh", function (req, res) {
  oauth2
    .create(req.session.credentials)
    .accessToken.create(req.session.oauth2_flow.token)
    .refresh()
    .then((token) => {
      req.session.oauth2_flow = token // refresh returns {token:{access_token}} because why not...
      res.send({ result: "success", token: token.token })
    })
    .catch((err) => {
      res.send(JSON.stringify({ error: err.toString() }))
    })
})

app.get("/oauth2/revoke", (req, res) => {
  oauth2
    .create(req.session.credentials)
    .accessToken.create(req.session.oauth2_flow.token)
    .revoke(req.query.type || "access_token")
    .then(() => {
      res.sendStatus(201)
    })
    .catch((err) => {
      res.send(JSON.stringify({ error: err.toString() }))
    })
})

app.get("/oauth2/validate-jwt", async (req, res) => {
  try {
    const decoded = await verifyToken(
      req.session.oauth2_flow.token.access_token,
    )
    res.send(decoded)
  } catch (err) {
    console.error(err)
    res.sendStatus(400)
  }
})

app.get("/oauth2/introspect/at", (req, res) => {
  const params = new URLSearchParams()
  params.append("token", req.session.oauth2_flow.token.access_token)

  requestJson(new URL("/oauth2/introspect", config.admin).toString(), {
    method: "POST",
    body: params,
  })
    .then((body) => res.json({ result: "success", body }))
    .catch((err) => {
      console.error(err)
      res.send(JSON.stringify({ error: err.toString() }))
    })
})

app.get("/oauth2/introspect/rt", async (req, res) => {
  const params = new URLSearchParams()
  params.append("token", req.session.oauth2_flow.token.refresh_token)

  requestJson(new URL("/oauth2/introspect", config.admin).toString(), {
    method: "POST",
    body: params,
  })
    .then((body) => res.json({ result: "success", body }))
    .catch((err) => {
      res.send(JSON.stringify({ error: err.toString() }))
    })
})

// client credentials

app.get("/oauth2/cc", (req, res) => {
  const credentials = {
    client: {
      id: req.query.client_id,
      secret: req.query.client_secret,
    },
    auth: {
      tokenHost: config.public,
      tokenPath: "/oauth2/token",
    },
    options: {
      authorizationMethod: "header",
    },
  }

  oauth2
    .create(credentials)
    .clientCredentials.getToken({ scope: req.query.scope.split(" ") })
    .then((token) => {
      res.send({ result: "success", token })
    })
    .catch((err) => {
      if (err.data.payload) {
        res.send(JSON.stringify(err.data.payload))
        return
      }

      res.send(JSON.stringify({ error: err.toString() }))
    })
})

// openid

app.get("/openid/code", async (req, res) => {
  const credentials = {
    client_id: req.query.client_id,
    client_secret: req.query.client_secret,
  }

  const state = uuid.v4()
  const nonce = uuid.v4()
  const scope = req.query.scope || ""

  req.session.oidc_credentials = credentials
  req.session.state = state
  req.session.nonce = nonce
  req.session.scope = scope.split(" ")

  const client = await nc(req)
  const url = client.authorizationUrl({
    redirect_uri: `${redirect_uri}/openid/callback`,
    scope: scope,
    state: state,
    nonce: nonce,
    prompt: req.query.prompt,
  })
  res.redirect(url)
})

app.get("/openid/callback", async (req, res) => {
  if (req.query.error) {
    res.send(JSON.stringify(Object.assign({ result: "error" }, req.query)))
    return
  }

  if (req.query.state !== req.session.state) {
    res.send(JSON.stringify({ result: "error", error: "states mismatch" }))
    return
  }

  if (!req.query.code) {
    res.send(JSON.stringify({ result: "error", error: "no code given" }))
    return
  }

  // Exchange the code and verify the ID token manually: openid-client v2
  // only verifies classical algorithms, while Hydra issues ML-DSA-87 ID
  // tokens in the CNSA-2.0-aligned profile.
  try {
    const credentials = req.session.oidc_credentials
    const params = new URLSearchParams()
    params.append("grant_type", "authorization_code")
    params.append("code", req.query.code)
    params.append("redirect_uri", redirect_uri + "/openid/callback")
    const token = await requestJson(
      new URL("/oauth2/token", config.public).toString(),
      {
        method: "POST",
        body: params,
        headers: {
          Authorization:
            "Basic " +
            Buffer.from(
              credentials.client_id + ":" + credentials.client_secret,
            ).toString("base64"),
        },
      },
    )
    const claims = token.id_token ? await verifyToken(token.id_token) : {}
    if (claims.nonce && claims.nonce !== req.session.nonce) {
      throw new Error("nonce mismatch")
    }
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
    if (token.id_token && !audiences.includes(credentials.client_id)) {
      throw new Error("audience mismatch")
    }
    req.session.openid_token = token
    req.session.openid_claims = claims
    res.send({ result: "success", token, claims })
  } catch (err) {
    console.error(err)
    res.send(JSON.stringify({ error: err.toString() }))
  }
})

app.get("/openid/userinfo", async (req, res) => {
  // Userinfo is always a signed JWT in the CNSA-2.0-aligned profile;
  // verify it against the AKP JWKS and return the claims as JSON.
  try {
    const response = await fetch(
      new URL("/userinfo", config.public).toString(),
      {
        headers: {
          Authorization: "Bearer " + req.session.openid_token.access_token,
        },
      },
    )
    const body = await response.text()
    if (!response.ok) {
      throw new Error("userinfo failed: " + response.status + " " + body)
    }
    const contentType = response.headers.get("content-type") || ""
    if (
      contentType.includes("application/jwt") ||
      body.split(".").length === 3
    ) {
      res.json(await verifyToken(body.trim()))
    } else {
      res.json(JSON.parse(body))
    }
  } catch (err) {
    console.error(err)
    res.send(JSON.stringify({ error: err.toString() }))
  }
})

app.get("/openid/revoke/at", async (req, res) => {
  const client = await nc(req)
  client
    .revoke(req.session.openid_token.access_token)
    .then(() => res.json({ result: "success" }))
    .catch((err) => {
      res.send(JSON.stringify({ error: err.toString() }))
    })
})

app.get("/openid/revoke/rt", async (req, res) => {
  const client = await nc(req)
  client
    .revoke(req.session.openid_token.refresh_token)
    .then(() => res.json({ result: "success" }))
    .catch((err) => {
      res.send(JSON.stringify({ error: err.toString() }))
    })
})

app.get("/openid/session/end", async (req, res) => {
  const client = await nc(req)
  const state = uuid.v4()

  if (req.query.simple) {
    res.redirect(new URL("/oauth2/sessions/logout", config.public).toString())
  } else {
    req.session.logout_state = state
    res.redirect(
      client.endSessionUrl({
        state,
        id_token_hint:
          req.query.id_token_hint || req.session.openid_token.id_token,
      }),
    )
  }
})

app.get("/openid/session/end/fc", async (req, res) => {
  if (req.session.openid_claims.sid !== req.query.sid) {
    res.sendStatus(400)
    return
  }

  if (req.session.openid_claims.iss !== req.query.iss) {
    res.sendStatus(400)
    return
  }

  setTimeout(() => {
    req.session.destroy(() => {
      res.send("ok")
    })
  }, 500)
})

app.post("/openid/session/end/bc", async (req, res) => {
  try {
    const decoded = await verifyToken(req.body.logout_token)

    if (decoded.nonce) {
      console.error("nonce is set but should not be", decoded.nonce)
      res.sendStatus(400)
      return
    }

    if (!decoded.sid || decoded.sid.length === 0) {
      console.error("sid should be set but is not", decoded.sid)
      res.sendStatus(400)
      return
    }

    if (!decoded.iss || decoded.iss.indexOf(config.url) === -1) {
      console.error("issuer is mismatching", decoded.iss, config.url)
      res.sendStatus(400)
      return
    }

    blacklistedSid.push(decoded.sid)
    res.send("ok")
  } catch (err) {
    console.error(err)
    res.sendStatus(400)
  }
})

app.get("/openid/session/check", async (req, res) => {
  const { openid_claims: { sid = "" } = {} } = req.session

  if (blacklistedSid.indexOf(sid) > -1) {
    req.session.destroy(() => {
      res.json({ has_session: false })
    })
    return
  }

  res.json({
    has_session:
      Boolean(req.session.oauth2_flow) ||
      (Boolean(req.session.openid_token) && Boolean(req.session.openid_claims)),
  })
})

app.get("/empty", (req, res) => {
  res.setHeader("Content-Type", "text/html")
  res.send(Buffer.from("<div>Nothing to see here.</div>"))
})

app.listen(config.port, function () {
  console.log(`Listening on port ${config.port}!`)
})
