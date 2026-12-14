const { SystemSettings } = require("../models/systemSettings");
const { TemporaryAuthToken } = require("../models/temporaryAuthToken");
const { EventLogs } = require("../models/eventLogs");
const { Telemetry } = require("../models/telemetry");
const { User } = require("../models/user");
const {
  OIDCError,
  oidcEnabled,
  redirectUriFor,
  createAuthorizationRequest,
  completeAuthorization,
  readFlowCookie,
  flowCookie,
} = require("../utils/OIDC");
const { resolveOIDCUser } = require("../utils/OIDC/users");

/**
 * The app's origin for redirects back to the frontend. In development the
 * frontend runs on its own port, in production the server serves it.
 */
function frontendOrigin() {
  return process.env.NODE_ENV === "development" ? "http://localhost:3000" : "";
}

/**
 * Redirects to the frontend page that finishes an OIDC sign in, with either a
 * single-use token or an error to show.
 * @param {import("express").Response} response
 * @param {{token?: string, error?: string}} params
 */
function redirectToFrontend(response, params) {
  const query = new URLSearchParams(params).toString();
  response.redirect(`${frontendOrigin()}/sso/oidc?${query}`);
}

/**
 * Exchanges a single-use temporary auth token for a session. Shared by Simple
 * SSO and OIDC, which both hand the browser such a token after sign in.
 * @param {import("express").Request} request
 * @param {import("express").Response} response
 */
async function temporaryTokenLogin(request, response) {
  const { token: tempAuthToken } = request.query;
  const { sessionToken, token, error } =
    await TemporaryAuthToken.validate(tempAuthToken);

  if (error) {
    await EventLogs.logEvent("failed_login_invalid_temporary_auth_token", {
      ip: request.ip || "Unknown IP",
      multiUserMode: true,
    });
    return response.status(401).json({
      valid: false,
      token: null,
      message: `[001] An error occurred while validating the token: ${error}`,
    });
  }

  await Telemetry.sendTelemetry(
    "login_event",
    { multiUserMode: true },
    token.user.id
  );
  await EventLogs.logEvent(
    "login_event",
    {
      ip: request.ip || "Unknown IP",
      username: token.user.username || "Unknown user",
    },
    token.user.id
  );

  response.status(200).json({
    valid: true,
    // Fetched again so a custom role's permissions are on the user.
    user: await User.get({ id: token.user.id }),
    token: sessionToken,
    message: null,
  });
}

/**
 * Rejects the request unless OIDC is configured and the instance is in
 * multi-user mode.
 */
async function oidcAvailable(_, response, next) {
  if (!oidcEnabled())
    return response.status(403).send("OIDC sign in is not configured.");
  if (!(await SystemSettings.isMultiUserMode()))
    return response
      .status(403)
      .send("Multi-User mode must be enabled to use OIDC sign in.");
  next();
}

function isSecure(request) {
  const protocol = request.headers["x-forwarded-proto"] || request.protocol;
  return String(protocol).split(",")[0].trim() === "https";
}

function ssoEndpoints(app) {
  if (!app) return;

  app.get("/sso/oidc/login", [oidcAvailable], async (request, response) => {
    try {
      const { url, flowToken } = await createAuthorizationRequest({
        redirectUri: redirectUriFor(request),
      });
      response.setHeader(
        "Set-Cookie",
        flowCookie(flowToken, { secure: isSecure(request) })
      );
      response.redirect(url);
    } catch (error) {
      console.error("[OIDC] Failed to start sign in:", error.message);
      redirectToFrontend(response, {
        error:
          error instanceof OIDCError
            ? error.message
            : "Could not start sign in with the identity provider.",
      });
    }
  });

  app.get("/sso/oidc/callback", [oidcAvailable], async (request, response) => {
    // The flow state is single use, whatever the outcome.
    const flowToken = readFlowCookie(request);
    response.setHeader(
      "Set-Cookie",
      flowCookie("", { secure: isSecure(request) })
    );

    try {
      const identity = await completeAuthorization({
        query: request.query,
        flowToken,
      });
      const { user, created, linked } = await resolveOIDCUser(identity);

      if (created)
        await EventLogs.logEvent(
          "user_created_via_oidc",
          { username: user.username, issuer: identity.issuer },
          user.id
        );
      if (linked)
        await EventLogs.logEvent(
          "user_linked_via_oidc",
          { username: user.username, issuer: identity.issuer },
          user.id
        );

      const { token, error } = await TemporaryAuthToken.issue(user.id);
      if (!token) throw new Error(error);
      redirectToFrontend(response, { token });
    } catch (error) {
      console.error("[OIDC] Sign in failed:", error.message);
      await EventLogs.logEvent("failed_login_oidc", {
        ip: request.ip || "Unknown IP",
        reason: error.code || "unknown",
      });
      redirectToFrontend(response, {
        error:
          error instanceof OIDCError
            ? error.message
            : "Sign in with the identity provider failed.",
      });
    }
  });

  app.get("/request-token/sso/oidc", [oidcAvailable], temporaryTokenLogin);
}

module.exports = { ssoEndpoints, temporaryTokenLogin };
