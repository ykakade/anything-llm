/* eslint-env jest */
/**
 * Runs the OIDC relying party against a mock identity provider on a local
 * HTTP server: discovery, the PKCE code exchange, ID token verification and
 * every check that has to reject a forged or replayed sign in.
 */
const crypto = require("crypto");
const http = require("http");
const JWT = require("jsonwebtoken");
const {
  OIDCError,
  createAuthorizationRequest,
  completeAuthorization,
  normalizeIssuer,
  normalizeScopes,
  readFlowCookie,
  flowCookie,
  resetOIDCCache,
} = require("../../../utils/OIDC");

const CLIENT_ID = "anythingllm";
const CLIENT_SECRET = "s3cr3t:with/specials";
const REDIRECT_URI = "http://localhost:3001/api/sso/oidc/callback";

function makeKey(kid) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  return {
    kid,
    privateKey,
    jwk: { ...publicKey.export({ format: "jwk" }), kid, use: "sig", alg: "RS256" },
  };
}

/**
 * A tiny OIDC provider. Each test can change what it publishes or returns
 * through `idp.state`, and read what the relying party sent it from
 * `idp.requests`.
 */
function createMockIdP() {
  const idp = {
    issuer: null,
    keys: [makeKey("key-1")],
    requests: { token: [], userinfo: [], jwks: 0 },
    state: {},
  };

  idp.reset = () => {
    idp.requests = { token: [], userinfo: [], jwks: 0 };
    idp.state = {
      discovery: {},
      // Claims (or overrides) for the next ID token.
      claims: {},
      header: {},
      signWith: idp.keys[0],
      tokenStatus: 200,
      tokenResponse: null,
      userinfo: null,
      expectedChallenge: null,
    };
  };

  idp.idToken = (claims = {}, { key = idp.state.signWith, header = {} } = {}) => {
    const now = Math.floor(Date.now() / 1000);
    return JWT.sign(
      {
        iss: idp.issuer,
        aud: CLIENT_ID,
        sub: "user-123",
        iat: now,
        exp: now + 300,
        email: "jane@example.com",
        email_verified: true,
        ...claims,
      },
      key.privateKey,
      { algorithm: "RS256", keyid: key.kid, ...header }
    );
  };

  idp.server = http.createServer((req, res) => {
    const url = new URL(req.url, idp.issuer);
    const send = (status, body) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(body));
    };

    if (url.pathname === "/.well-known/openid-configuration")
      return send(200, {
        issuer: idp.issuer,
        authorization_endpoint: `${idp.issuer}/authorize`,
        token_endpoint: `${idp.issuer}/token`,
        jwks_uri: `${idp.issuer}/jwks`,
        userinfo_endpoint: `${idp.issuer}/userinfo`,
        ...idp.state.discovery,
      });

    if (url.pathname === "/jwks") {
      idp.requests.jwks++;
      return send(200, { keys: idp.keys.map((key) => key.jwk) });
    }

    if (url.pathname === "/userinfo") {
      idp.requests.userinfo.push(req.headers.authorization);
      return send(200, idp.state.userinfo || {});
    }

    if (url.pathname === "/token") {
      let body = "";
      req.on("data", (chunk) => (body += chunk));
      req.on("end", () => {
        const form = Object.fromEntries(new URLSearchParams(body));
        idp.requests.token.push({ form, authorization: req.headers.authorization });
        if (idp.state.tokenStatus !== 200)
          return send(idp.state.tokenStatus, {
            error: "invalid_grant",
            error_description: "Code expired",
          });
        if (idp.state.tokenResponse) return send(200, idp.state.tokenResponse);
        const verifierHash = crypto
          .createHash("sha256")
          .update(form.code_verifier || "")
          .digest("base64url");
        if (verifierHash !== idp.state.expectedChallenge)
          return send(400, { error: "invalid_grant", error_description: "PKCE" });
        return send(200, {
          access_token: "access-token",
          token_type: "Bearer",
          id_token: idp.idToken({ nonce: idp.state.nonce, ...idp.state.claims }),
        });
      });
      return;
    }

    send(404, { error: "not_found" });
  });

  return idp;
}

/** Runs the first half of a sign in, as the login endpoint would. */
async function startSignIn(idp) {
  const { url, flowToken } = await createAuthorizationRequest({
    redirectUri: REDIRECT_URI,
  });
  const params = new URL(url).searchParams;
  idp.state.nonce = params.get("nonce");
  idp.state.expectedChallenge = params.get("code_challenge");
  return { url: new URL(url), params, flowToken };
}

async function expectOIDCError(promise, code) {
  const error = await promise.catch((e) => e);
  expect(error).toBeInstanceOf(OIDCError);
  expect(error.code).toBe(code);
  return error;
}

describe("OIDC relying party", () => {
  const idp = createMockIdP();
  const ORIGINAL_ENV = { ...process.env };

  beforeAll(async () => {
    await new Promise((resolve) => idp.server.listen(0, "127.0.0.1", resolve));
    idp.issuer = `http://127.0.0.1:${idp.server.address().port}`;
  });

  afterAll(async () => {
    await new Promise((resolve) => idp.server.close(resolve));
  });

  beforeEach(() => {
    idp.reset();
    resetOIDCCache();
    process.env = {
      ...ORIGINAL_ENV,
      JWT_SECRET: "test-jwt-secret",
      OIDC_ISSUER: `${idp.issuer}/`,
      OIDC_CLIENT_ID: CLIENT_ID,
      OIDC_CLIENT_SECRET: CLIENT_SECRET,
    };
    jest.spyOn(console, "error").mockImplementation(() => {});
  });

  afterEach(() => {
    process.env = ORIGINAL_ENV;
    jest.restoreAllMocks();
  });

  describe("configuration", () => {
    it("accepts an issuer or its discovery URL", () => {
      expect(normalizeIssuer("https://idp.test/realms/a/")).toBe(
        "https://idp.test/realms/a"
      );
      expect(
        normalizeIssuer(
          "https://idp.test/realms/a/.well-known/openid-configuration"
        )
      ).toBe("https://idp.test/realms/a");
      expect(normalizeIssuer("")).toBeNull();
    });

    it("always requests the openid scope", () => {
      expect(normalizeScopes("email profile")).toBe("openid email profile");
      expect(normalizeScopes("openid,email  groups")).toBe(
        "openid email groups"
      );
      expect(normalizeScopes(undefined)).toBe("openid email profile");
    });
  });

  describe("authorization request", () => {
    it("sends the user to the provider with PKCE, state and nonce", async () => {
      const { url, params, flowToken } = await startSignIn(idp);
      expect(`${url.origin}${url.pathname}`).toBe(`${idp.issuer}/authorize`);
      expect(params.get("response_type")).toBe("code");
      expect(params.get("client_id")).toBe(CLIENT_ID);
      expect(params.get("redirect_uri")).toBe(REDIRECT_URI);
      expect(params.get("scope")).toBe("openid email profile");
      expect(params.get("code_challenge_method")).toBe("S256");
      expect(params.get("state")).toHaveLength(43);
      expect(params.get("nonce")).not.toBe(params.get("state"));

      // The flow cookie holds the verifier that matches the challenge sent.
      const flow = JWT.decode(flowToken);
      expect(flow.state).toBe(params.get("state"));
      expect(flow.nonce).toBe(params.get("nonce"));
      expect(
        crypto.createHash("sha256").update(flow.codeVerifier).digest("base64url")
      ).toBe(params.get("code_challenge"));
    });

    it("signs the flow cookie with a key that can't verify session tokens", async () => {
      const { flowToken } = await startSignIn(idp);
      expect(() => JWT.verify(flowToken, process.env.JWT_SECRET)).toThrow(
        "invalid signature"
      );
    });

    it("rejects a provider whose discovery issuer doesn't match", async () => {
      idp.state.discovery = { issuer: "https://evil.example.com" };
      await expectOIDCError(
        createAuthorizationRequest({ redirectUri: REDIRECT_URI }),
        "issuer_mismatch"
      );
    });

    it("explains when the provider can't be reached", async () => {
      process.env.OIDC_ISSUER = "http://127.0.0.1:1";
      await expectOIDCError(
        createAuthorizationRequest({ redirectUri: REDIRECT_URI }),
        "provider_unreachable"
      );
    });
  });

  describe("callback", () => {
    it("exchanges the code and returns the verified claims", async () => {
      const { params, flowToken } = await startSignIn(idp);
      const { issuer, claims } = await completeAuthorization({
        query: { code: "auth-code", state: params.get("state") },
        flowToken,
      });

      expect(issuer).toBe(idp.issuer);
      expect(claims).toMatchObject({
        sub: "user-123",
        email: "jane@example.com",
        email_verified: true,
      });

      const [{ form, authorization }] = idp.requests.token;
      expect(form).toMatchObject({
        grant_type: "authorization_code",
        code: "auth-code",
        redirect_uri: REDIRECT_URI,
      });
      expect(form.client_secret).toBeUndefined();
      // client_secret_basic, with both parts form-encoded first.
      expect(Buffer.from(authorization.split(" ")[1], "base64").toString()).toBe(
        `${CLIENT_ID}:${encodeURIComponent(CLIENT_SECRET)}`
      );
    });

    it("uses client_secret_post when that is all the provider supports", async () => {
      idp.state.discovery = {
        token_endpoint_auth_methods_supported: ["client_secret_post"],
      };
      const { params, flowToken } = await startSignIn(idp);
      await completeAuthorization({
        query: { code: "auth-code", state: params.get("state") },
        flowToken,
      });
      const [{ form, authorization }] = idp.requests.token;
      expect(authorization).toBeUndefined();
      expect(form).toMatchObject({
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
      });
    });

    it("works as a public client with no secret", async () => {
      delete process.env.OIDC_CLIENT_SECRET;
      const { params, flowToken } = await startSignIn(idp);
      await completeAuthorization({
        query: { code: "auth-code", state: params.get("state") },
        flowToken,
      });
      const [{ form, authorization }] = idp.requests.token;
      expect(authorization).toBeUndefined();
      expect(form.client_id).toBe(CLIENT_ID);
      expect(form.client_secret).toBeUndefined();
    });

    it("rejects a state that doesn't match the flow cookie", async () => {
      const { flowToken } = await startSignIn(idp);
      await expectOIDCError(
        completeAuthorization({
          query: { code: "auth-code", state: "attacker-state" },
          flowToken,
        }),
        "state_mismatch"
      );
      expect(idp.requests.token).toHaveLength(0);
    });

    it("rejects a callback without the flow cookie (login CSRF)", async () => {
      const { params } = await startSignIn(idp);
      await expectOIDCError(
        completeAuthorization({
          query: { code: "auth-code", state: params.get("state") },
          flowToken: null,
        }),
        "invalid_flow"
      );
    });

    it("rejects a forged or expired flow cookie", async () => {
      const { params } = await startSignIn(idp);
      const forged = JWT.sign(
        { state: params.get("state"), nonce: "n", codeVerifier: "v" },
        process.env.JWT_SECRET,
        { audience: "anythingllm-oidc-flow" }
      );
      await expectOIDCError(
        completeAuthorization({
          query: { code: "auth-code", state: params.get("state") },
          flowToken: forged,
        }),
        "invalid_flow"
      );

      jest.useFakeTimers({ now: Date.now(), doNotFake: ["setImmediate", "nextTick"] });
      try {
        const { params: p2, flowToken } = await startSignIn(idp);
        jest.setSystemTime(Date.now() + 11 * 60 * 1000);
        await expectOIDCError(
          completeAuthorization({
            query: { code: "auth-code", state: p2.get("state") },
            flowToken,
          }),
          "invalid_flow"
        );
      } finally {
        jest.useRealTimers();
      }
    });

    it("passes the provider's error back", async () => {
      const { flowToken } = await startSignIn(idp);
      const error = await expectOIDCError(
        completeAuthorization({
          query: { error: "access_denied", error_description: "User said no" },
          flowToken,
        }),
        "provider_error"
      );
      expect(error.message).toContain("access_denied");
      expect(error.message).toContain("User said no");
    });

    it("rejects a response from another issuer (RFC 9207)", async () => {
      const { params, flowToken } = await startSignIn(idp);
      await expectOIDCError(
        completeAuthorization({
          query: {
            code: "auth-code",
            state: params.get("state"),
            iss: "https://evil.example.com",
          },
          flowToken,
        }),
        "issuer_mismatch"
      );
    });

    it("reports a rejected code exchange", async () => {
      idp.state.tokenStatus = 400;
      const { params, flowToken } = await startSignIn(idp);
      const error = await expectOIDCError(
        completeAuthorization({
          query: { code: "auth-code", state: params.get("state") },
          flowToken,
        }),
        "provider_error"
      );
      expect(error.message).toContain("Code expired");
    });
  });

  describe("ID token verification", () => {
    async function signInWith({ claims, idToken } = {}) {
      const { params, flowToken } = await startSignIn(idp);
      if (claims) idp.state.claims = claims;
      if (idToken)
        idp.state.tokenResponse = {
          access_token: "access-token",
          id_token: idToken(idp.state.nonce),
        };
      return completeAuthorization({
        query: { code: "auth-code", state: params.get("state") },
        flowToken,
      });
    }

    it("rejects a nonce from another sign in (replay)", async () => {
      await expectOIDCError(
        signInWith({ claims: { nonce: "old-nonce" } }),
        "nonce_mismatch"
      );
    });

    it("rejects a token issued to another client", async () => {
      const error = await expectOIDCError(
        signInWith({ claims: { aud: "some-other-app" } }),
        "invalid_id_token"
      );
      expect(error.message).toContain("audience");
    });

    it("rejects a token from another issuer", async () => {
      await expectOIDCError(
        signInWith({ claims: { iss: "https://evil.example.com" } }),
        "invalid_id_token"
      );
    });

    it("rejects an expired token", async () => {
      const past = Math.floor(Date.now() / 1000) - 3600;
      await expectOIDCError(
        signInWith({ claims: { iat: past - 300, exp: past } }),
        "invalid_id_token"
      );
    });

    it("requires azp to be this client when there are several audiences", async () => {
      await expectOIDCError(
        signInWith({ claims: { aud: [CLIENT_ID, "other"], azp: "other" } }),
        "invalid_id_token"
      );
      await expect(
        signInWith({ claims: { aud: [CLIENT_ID, "other"], azp: CLIENT_ID } })
      ).resolves.toBeDefined();
    });

    it("rejects a token signed by a key the provider doesn't publish", async () => {
      const attacker = makeKey("key-1");
      await expectOIDCError(
        signInWith({
          idToken: (nonce) => idp.idToken({ nonce }, { key: attacker }),
        }),
        "invalid_id_token"
      );
    });

    it("rejects unsigned tokens", async () => {
      await expectOIDCError(
        signInWith({
          idToken: (nonce) =>
            JWT.sign(
              {
                iss: idp.issuer,
                aud: CLIENT_ID,
                sub: "user-123",
                nonce,
                exp: Math.floor(Date.now() / 1000) + 60,
              },
              null,
              { algorithm: "none" }
            ),
        }),
        "unsupported_algorithm"
      );
    });

    it("accepts HS256 tokens signed with the client secret", async () => {
      const { claims } = await signInWith({
        idToken: (nonce) =>
          JWT.sign(
            {
              iss: idp.issuer,
              aud: CLIENT_ID,
              sub: "user-hs",
              nonce,
              exp: Math.floor(Date.now() / 1000) + 60,
            },
            CLIENT_SECRET,
            { algorithm: "HS256" }
          ),
      });
      expect(claims.sub).toBe("user-hs");
    });

    it("refetches the JWKS once when the provider rotates its keys", async () => {
      await signInWith();
      expect(idp.requests.jwks).toBe(1);

      const rotated = makeKey("key-2");
      idp.keys.push(rotated);
      // Past the minimum refresh interval.
      const now = Date.now();
      jest.spyOn(Date, "now").mockReturnValue(now + 60 * 1000);
      await signInWith({
        idToken: (nonce) => idp.idToken({ nonce }, { key: rotated }),
      });
      expect(idp.requests.jwks).toBe(2);
      idp.keys.pop();
    });

    it("fetches userinfo when the ID token has no email or username", async () => {
      idp.state.userinfo = {
        sub: "user-123",
        email: "jane@example.com",
        email_verified: true,
        preferred_username: "jane",
      };
      const { claims } = await signInWith({
        claims: { email: undefined, email_verified: undefined },
      });
      expect(idp.requests.userinfo).toEqual(["Bearer access-token"]);
      expect(claims).toMatchObject({
        sub: "user-123",
        preferred_username: "jane",
        email: "jane@example.com",
      });
    });

    it("ignores userinfo about a different subject", async () => {
      idp.state.userinfo = { sub: "someone-else", email: "admin@example.com" };
      const { claims } = await signInWith({
        claims: { email: undefined, email_verified: undefined },
      });
      expect(claims.email).toBeUndefined();
    });
  });

  describe("flow cookie", () => {
    it("is http-only, scoped to the callback and readable back", () => {
      const cookie = flowCookie("a.b.c", { secure: true });
      expect(cookie).toContain("anythingllm_oidc_flow=a.b.c");
      expect(cookie).toContain("Path=/api/sso/oidc/callback");
      expect(cookie).toContain("HttpOnly");
      expect(cookie).toContain("SameSite=Lax");
      expect(cookie).toContain("Secure");
      expect(flowCookie("", { secure: false })).toContain("Max-Age=0");

      expect(
        readFlowCookie({
          headers: { cookie: "theme=dark; anythingllm_oidc_flow=a.b.c; x=1" },
        })
      ).toBe("a.b.c");
      expect(readFlowCookie({ headers: {} })).toBeNull();
    });
  });
});
