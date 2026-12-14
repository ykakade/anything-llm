const crypto = require("crypto");
const JWT = require("jsonwebtoken");

/**
 * A minimal OpenID Connect relying party for signing in to multi-user mode.
 *
 * It implements the authorization code flow with PKCE (S256) against any
 * provider that publishes a discovery document, and verifies the ID token
 * (signature against the provider's JWKS, issuer, audience, expiry and nonce)
 * before any of its claims are trusted.
 *
 * State, nonce and the PKCE verifier live in a short-lived signed cookie, so a
 * callback is only accepted in the browser that started the sign in.
 */

const FLOW_COOKIE = "anythingllm_oidc_flow";
const FLOW_AUDIENCE = "anythingllm-oidc-flow";
const FLOW_TTL_SECONDS = 10 * 60;
const CALLBACK_PATH = "/api/sso/oidc/callback";
const DISCOVERY_SUFFIX = "/.well-known/openid-configuration";
const HTTP_TIMEOUT_MS = 10_000;
const CACHE_TTL_MS = 60 * 60 * 1000;
// Don't refetch the JWKS more often than this when a token names an unknown key.
const JWKS_MIN_REFRESH_MS = 30 * 1000;
const CLOCK_TOLERANCE_SECONDS = 60;
const DEFAULT_SCOPES = "openid email profile";
const DEFAULT_BUTTON_LABEL = "Sign in with SSO";

const ASYMMETRIC_ALGORITHMS = [
  "RS256",
  "RS384",
  "RS512",
  "PS256",
  "PS384",
  "PS512",
  "ES256",
  "ES384",
  "ES512",
];
const SYMMETRIC_ALGORITHMS = ["HS256", "HS384", "HS512"];

class OIDCError extends Error {
  /**
   * @param {string} message - Safe to show to the person signing in.
   * @param {string} code - Short machine-readable reason, used in event logs.
   */
  constructor(message, code = "oidc_error") {
    super(message);
    this.name = "OIDCError";
    this.code = code;
  }
}

/** @type {Map<string, {metadata: Object, expiresAt: number}>} */
const discoveryCache = new Map();
/** @type {Map<string, {keys: Object[], fetchedAt: number}>} */
const jwksCache = new Map();

/**
 * Accepts either an issuer URL or the full discovery document URL and returns
 * the issuer without a trailing slash.
 * @param {string|undefined} value
 * @returns {string|null}
 */
function normalizeIssuer(value) {
  if (!value || typeof value !== "string") return null;
  let issuer = value.trim();
  if (issuer.endsWith(DISCOVERY_SUFFIX))
    issuer = issuer.slice(0, -DISCOVERY_SUFFIX.length);
  return issuer.replace(/\/+$/, "") || null;
}

/**
 * Makes sure `openid` is always requested, since without it the provider
 * will not return an ID token.
 * @param {string|undefined} value
 * @returns {string}
 */
function normalizeScopes(value) {
  const scopes = String(value || DEFAULT_SCOPES)
    .split(/[\s,]+/)
    .filter(Boolean);
  if (!scopes.includes("openid")) scopes.unshift("openid");
  return [...new Set(scopes)].join(" ");
}

/**
 * The current OIDC configuration, read from the environment.
 * @returns {{
 *  issuer: string|null,
 *  clientId: string|null,
 *  clientSecret: string|null,
 *  scopes: string,
 *  buttonLabel: string,
 *  defaultRole: string,
 *  autoProvision: boolean,
 *  linkByEmail: boolean,
 *  redirectUri: string|null,
 * }}
 */
function oidcConfig() {
  return {
    issuer: normalizeIssuer(process.env.OIDC_ISSUER),
    clientId: process.env.OIDC_CLIENT_ID || null,
    clientSecret: process.env.OIDC_CLIENT_SECRET || null,
    scopes: normalizeScopes(process.env.OIDC_SCOPES),
    buttonLabel: process.env.OIDC_BUTTON_LABEL || DEFAULT_BUTTON_LABEL,
    defaultRole: process.env.OIDC_DEFAULT_ROLE || "default",
    autoProvision: process.env.OIDC_AUTO_PROVISION !== "false",
    linkByEmail: process.env.OIDC_LINK_BY_EMAIL === "true",
    redirectUri: process.env.OIDC_REDIRECT_URI || null,
  };
}

/**
 * OIDC sign in is available once an issuer and client ID are set. A client
 * secret is optional so public clients (PKCE only) also work.
 * @returns {boolean}
 */
function oidcEnabled() {
  const { issuer, clientId } = oidcConfig();
  return !!issuer && !!clientId;
}

/**
 * The redirect URI to register with the provider. An explicit
 * OIDC_REDIRECT_URI wins, since the request host may not be the public one
 * behind a reverse proxy.
 * @param {import("express").Request} request
 * @returns {string}
 */
function redirectUriFor(request) {
  const { redirectUri } = oidcConfig();
  if (redirectUri) return redirectUri;
  const protocol = request.headers["x-forwarded-proto"] || request.protocol;
  const host = request.headers["x-forwarded-host"] || request.get("host");
  return `${String(protocol).split(",")[0].trim()}://${host}${CALLBACK_PATH}`;
}

function base64url(buffer) {
  return Buffer.from(buffer).toString("base64url");
}

function randomToken(bytes = 32) {
  return base64url(crypto.randomBytes(bytes));
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

/**
 * The flow cookie is signed with a key derived from JWT_SECRET so it can
 * never be mistaken for, or used as, a session token.
 * @returns {string}
 */
function flowSecret() {
  if (!process.env.JWT_SECRET)
    throw new OIDCError("JWT_SECRET must be set to use OIDC sign in.");
  return crypto
    .createHmac("sha256", process.env.JWT_SECRET)
    .update("anythingllm-oidc-flow")
    .digest("hex");
}

async function fetchJSON(url, options = {}, what = "request") {
  let response;
  try {
    response = await fetch(url, {
      ...options,
      headers: { Accept: "application/json", ...(options.headers || {}) },
      signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
    });
  } catch (error) {
    throw new OIDCError(
      `Could not reach the identity provider (${what}): ${error.message}`,
      "provider_unreachable"
    );
  }

  let body = null;
  try {
    body = await response.json();
  } catch {}

  if (!response.ok) {
    const detail =
      body?.error_description || body?.error || `HTTP ${response.status}`;
    throw new OIDCError(
      `The identity provider rejected the ${what}: ${detail}`,
      "provider_error"
    );
  }
  if (!body || typeof body !== "object")
    throw new OIDCError(
      `The identity provider returned an invalid ${what} response.`,
      "provider_error"
    );
  return body;
}

/**
 * Fetches and caches the provider's discovery document.
 * @param {string} issuer - Normalized issuer, see `normalizeIssuer`.
 * @returns {Promise<Object>}
 */
async function discover(issuer) {
  const cached = discoveryCache.get(issuer);
  if (cached && cached.expiresAt > Date.now()) return cached.metadata;

  const metadata = await fetchJSON(
    `${issuer}${DISCOVERY_SUFFIX}`,
    {},
    "discovery request"
  );
  for (const field of [
    "issuer",
    "authorization_endpoint",
    "token_endpoint",
    "jwks_uri",
  ]) {
    if (!metadata[field] || typeof metadata[field] !== "string")
      throw new OIDCError(
        `The identity provider's discovery document is missing "${field}".`,
        "invalid_discovery"
      );
  }
  // The spec requires an exact match. We only forgive a trailing slash, which
  // providers are inconsistent about and admins can't see in most UIs.
  if (normalizeIssuer(metadata.issuer) !== issuer)
    throw new OIDCError(
      `The discovery document's issuer (${metadata.issuer}) does not match the configured issuer (${issuer}).`,
      "issuer_mismatch"
    );

  discoveryCache.set(issuer, {
    metadata,
    expiresAt: Date.now() + CACHE_TTL_MS,
  });
  return metadata;
}

/**
 * Finds the public key that signed an ID token. When the key isn't in the
 * cached JWKS, the JWKS is fetched again once, so key rotation works.
 * @param {string} jwksUri
 * @param {{kid?: string, alg: string}} header
 * @returns {Promise<crypto.KeyObject>}
 */
async function signingKey(jwksUri, header) {
  const pick = (keys) => {
    const candidates = keys.filter(
      (key) =>
        (!key.use || key.use === "sig") &&
        (!key.alg || key.alg === header.alg) &&
        (!header.kid || key.kid === header.kid)
    );
    // Without a kid the provider must only publish one usable key.
    if (!header.kid && candidates.length !== 1) return null;
    return candidates[0] || null;
  };

  const cached = jwksCache.get(jwksUri);
  let jwk = cached ? pick(cached.keys) : null;
  if (
    !jwk &&
    (!cached || Date.now() - cached.fetchedAt > JWKS_MIN_REFRESH_MS)
  ) {
    const { keys } = await fetchJSON(jwksUri, {}, "signing keys request");
    if (!Array.isArray(keys))
      throw new OIDCError(
        "The identity provider returned invalid signing keys.",
        "invalid_jwks"
      );
    jwksCache.set(jwksUri, { keys, fetchedAt: Date.now() });
    jwk = pick(keys);
  }
  if (!jwk)
    throw new OIDCError(
      "The ID token was signed with a key the identity provider does not publish.",
      "unknown_signing_key"
    );

  try {
    return crypto.createPublicKey({ key: jwk, format: "jwk" });
  } catch (error) {
    throw new OIDCError(
      `The identity provider published an unusable signing key: ${error.message}`,
      "invalid_jwks"
    );
  }
}

/**
 * Starts a sign in: builds the provider's authorization URL and the signed
 * flow state to store in a cookie until the provider redirects back.
 * @param {{redirectUri: string}} options
 * @returns {Promise<{url: string, flowToken: string}>}
 */
async function createAuthorizationRequest({ redirectUri }) {
  const { issuer, clientId, scopes } = oidcConfig();
  const metadata = await discover(issuer);
  const state = randomToken();
  const nonce = randomToken();
  const codeVerifier = randomToken(48);
  const codeChallenge = base64url(
    crypto.createHash("sha256").update(codeVerifier).digest()
  );

  const url = new URL(metadata.authorization_endpoint);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", clientId);
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("scope", scopes);
  url.searchParams.set("state", state);
  url.searchParams.set("nonce", nonce);
  url.searchParams.set("code_challenge", codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");

  const flowToken = JWT.sign(
    { state, nonce, codeVerifier, redirectUri, issuer },
    flowSecret(),
    { expiresIn: FLOW_TTL_SECONDS, audience: FLOW_AUDIENCE }
  );
  return { url: url.toString(), flowToken };
}

/**
 * Exchanges the authorization code for tokens at the token endpoint.
 * @returns {Promise<{id_token?: string, access_token?: string}>}
 */
async function exchangeCode({ metadata, code, redirectUri, codeVerifier }) {
  const { clientId, clientSecret } = oidcConfig();
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: redirectUri,
    code_verifier: codeVerifier,
  });
  const headers = { "Content-Type": "application/x-www-form-urlencoded" };

  const methods = metadata.token_endpoint_auth_methods_supported;
  if (!clientSecret) {
    body.set("client_id", clientId);
  } else if (
    Array.isArray(methods) &&
    !methods.includes("client_secret_basic") &&
    methods.includes("client_secret_post")
  ) {
    body.set("client_id", clientId);
    body.set("client_secret", clientSecret);
  } else {
    // client_secret_basic is the spec default. Both parts are form-encoded
    // first (RFC 6749 2.3.1).
    const credentials = `${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`;
    headers.Authorization = `Basic ${Buffer.from(credentials).toString("base64")}`;
  }

  return await fetchJSON(
    metadata.token_endpoint,
    { method: "POST", headers, body: body.toString() },
    "token request"
  );
}

/**
 * Verifies an ID token per OIDC Core 3.1.3.7 and returns its claims.
 * @param {string} idToken
 * @param {{metadata: Object, nonce: string}} options
 * @returns {Promise<Object>}
 */
async function verifyIdToken(idToken, { metadata, nonce }) {
  const { clientId, clientSecret } = oidcConfig();
  if (!idToken || typeof idToken !== "string")
    throw new OIDCError(
      "The identity provider did not return an ID token.",
      "missing_id_token"
    );

  const decoded = JWT.decode(idToken, { complete: true });
  if (!decoded?.header)
    throw new OIDCError("The ID token is malformed.", "invalid_id_token");

  const { alg } = decoded.header;
  let key;
  if (ASYMMETRIC_ALGORITHMS.includes(alg)) {
    key = await signingKey(metadata.jwks_uri, decoded.header);
  } else if (SYMMETRIC_ALGORITHMS.includes(alg) && clientSecret) {
    key = clientSecret;
  } else {
    throw new OIDCError(
      `The ID token uses an unsupported signing algorithm (${alg}).`,
      "unsupported_algorithm"
    );
  }

  let claims;
  try {
    claims = JWT.verify(idToken, key, {
      algorithms: [alg],
      issuer: metadata.issuer,
      audience: clientId,
      clockTolerance: CLOCK_TOLERANCE_SECONDS,
    });
  } catch (error) {
    throw new OIDCError(
      `The ID token is invalid: ${error.message}`,
      "invalid_id_token"
    );
  }

  if (typeof claims.exp !== "number")
    throw new OIDCError("The ID token has no expiry.", "invalid_id_token");
  if (!claims.sub || typeof claims.sub !== "string")
    throw new OIDCError("The ID token has no subject.", "invalid_id_token");

  const audiences = [].concat(claims.aud);
  if ((audiences.length > 1 || claims.azp) && claims.azp !== clientId)
    throw new OIDCError(
      "The ID token was issued to a different client.",
      "invalid_id_token"
    );
  if (!safeEqual(claims.nonce, nonce))
    throw new OIDCError(
      "The ID token's nonce does not match this sign in.",
      "nonce_mismatch"
    );

  return claims;
}

/**
 * Some providers keep the ID token small and only put email and profile
 * claims on the userinfo endpoint. Claims from the ID token always win, and
 * userinfo is ignored unless it is about the same subject.
 */
async function withUserInfo(claims, { metadata, accessToken }) {
  if (claims.email || claims.preferred_username) return claims;
  if (!metadata.userinfo_endpoint || !accessToken) return claims;

  try {
    const userInfo = await fetchJSON(
      metadata.userinfo_endpoint,
      { headers: { Authorization: `Bearer ${accessToken}` } },
      "userinfo request"
    );
    if (userInfo.sub !== claims.sub) return claims;
    return { ...userInfo, ...claims };
  } catch (error) {
    console.error("[OIDC] Failed to fetch userinfo:", error.message);
    return claims;
  }
}

/**
 * Finishes a sign in from the provider's redirect back to us.
 * @param {{query: Object, flowToken: string|null}} options
 * @returns {Promise<{issuer: string, claims: Object}>} Verified claims.
 */
async function completeAuthorization({ query = {}, flowToken }) {
  if (query.error) {
    const description = query.error_description
      ? `: ${String(query.error_description)}`
      : "";
    throw new OIDCError(
      `The identity provider returned an error (${String(query.error)})${description}`,
      "provider_error"
    );
  }

  let flow;
  try {
    flow = JWT.verify(String(flowToken || ""), flowSecret(), {
      audience: FLOW_AUDIENCE,
    });
  } catch {
    throw new OIDCError(
      "Your sign in session expired or was started in a different browser. Please try again.",
      "invalid_flow"
    );
  }

  const { issuer } = oidcConfig();
  if (flow.issuer !== issuer)
    throw new OIDCError(
      "The SSO configuration changed during sign in. Please try again.",
      "invalid_flow"
    );
  if (!safeEqual(String(query.state || ""), flow.state))
    throw new OIDCError(
      "The sign in response does not match this sign in attempt.",
      "state_mismatch"
    );
  if (!query.code)
    throw new OIDCError(
      "The identity provider did not return an authorization code.",
      "missing_code"
    );

  const metadata = await discover(issuer);
  // RFC 9207: when the provider says who it is, it must be who we asked.
  if (query.iss && query.iss !== metadata.issuer)
    throw new OIDCError(
      "The sign in response came from a different identity provider.",
      "issuer_mismatch"
    );

  const tokens = await exchangeCode({
    metadata,
    code: String(query.code),
    redirectUri: flow.redirectUri,
    codeVerifier: flow.codeVerifier,
  });
  const claims = await verifyIdToken(tokens.id_token, {
    metadata,
    nonce: flow.nonce,
  });
  return {
    issuer: metadata.issuer,
    claims: await withUserInfo(claims, {
      metadata,
      accessToken: tokens.access_token,
    }),
  };
}

/**
 * Reads the flow cookie from a request without needing a cookie parser.
 * @param {import("express").Request} request
 * @returns {string|null}
 */
function readFlowCookie(request) {
  const header = request.headers?.cookie;
  if (!header) return null;
  for (const part of header.split(";")) {
    const [name, ...value] = part.trim().split("=");
    if (name === FLOW_COOKIE) return decodeURIComponent(value.join("="));
  }
  return null;
}

/**
 * @param {string} value - Empty to clear the cookie.
 * @param {{secure: boolean}} options
 * @returns {string} A Set-Cookie header value.
 */
function flowCookie(value, { secure }) {
  return [
    `${FLOW_COOKIE}=${encodeURIComponent(value)}`,
    `Path=${CALLBACK_PATH}`,
    `Max-Age=${value ? FLOW_TTL_SECONDS : 0}`,
    "HttpOnly",
    // Lax so the cookie is sent on the provider's top-level redirect back.
    "SameSite=Lax",
    ...(secure ? ["Secure"] : []),
  ].join("; ");
}

/** Clears the caches. Used by tests and when the configuration changes. */
function resetOIDCCache() {
  discoveryCache.clear();
  jwksCache.clear();
}

module.exports = {
  OIDCError,
  CALLBACK_PATH,
  oidcConfig,
  oidcEnabled,
  normalizeIssuer,
  normalizeScopes,
  redirectUriFor,
  discover,
  createAuthorizationRequest,
  completeAuthorization,
  verifyIdToken,
  readFlowCookie,
  flowCookie,
  resetOIDCCache,
};
