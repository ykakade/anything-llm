const crypto = require("crypto");
const { User } = require("../../models/user");
const { UserSsoIdentity } = require("../../models/userSsoIdentity");
const { OIDCError, oidcConfig } = require("./index");

const USERNAME_MAX_LENGTH = 64;

/**
 * The email in the claims, only when the provider says it has verified it.
 * Some providers (e.g. AWS Cognito) send `email_verified` as a string.
 * @param {Object} claims
 * @returns {string|null} Lowercased email.
 */
function verifiedEmail(claims = {}) {
  if (typeof claims.email !== "string" || !claims.email.includes("@"))
    return null;
  if (claims.email_verified !== true && claims.email_verified !== "true")
    return null;
  return claims.email.trim().toLowerCase();
}

/**
 * Turns a claim into something that passes `User.validations.username`, or
 * null when nothing usable is left.
 * @param {unknown} value
 * @returns {string|null}
 */
function toUsername(value) {
  if (typeof value !== "string") return null;
  let username = value
    .trim()
    .toLowerCase()
    .replace(/\s+/g, ".")
    .replace(/[^a-z0-9._@-]/g, "")
    .replace(/^[^a-z]+/, "")
    .slice(0, USERNAME_MAX_LENGTH);
  if (username.length < 2) return null;
  return User.usernameRegex.test(username) ? username : null;
}

/**
 * The usernames to try for a new user, most preferred first. An email is
 * only used when it is verified, because email linking matches on username.
 * @param {Object} claims
 * @returns {string[]}
 */
function usernameCandidates(claims = {}) {
  const candidates = [
    verifiedEmail(claims),
    claims.preferred_username,
    claims.email?.split?.("@")?.[0],
    claims.name,
  ]
    .map(toUsername)
    .filter(Boolean);
  return candidates.length ? [...new Set(candidates)] : ["user"];
}

/**
 * Picks a free username. A taken one is never reused, so provisioning can't
 * attach an identity to someone else's account by picking their username.
 * @param {Object} claims
 * @returns {Promise<string>}
 */
async function availableUsername(claims) {
  const candidates = usernameCandidates(claims);
  for (const candidate of candidates) {
    if (!(await User._get({ username: candidate }))) return candidate;
  }

  const base = candidates[0].slice(0, USERNAME_MAX_LENGTH - 5);
  for (let attempt = 0; attempt < 5; attempt++) {
    const candidate = `${base}-${crypto.randomBytes(2).toString("hex")}`;
    if (!(await User._get({ username: candidate }))) return candidate;
  }
  throw new OIDCError(
    "Could not pick a username for your account. Please contact an administrator.",
    "username_unavailable"
  );
}

/**
 * SSO users sign in through the provider, so they get a random password no
 * one knows. It satisfies any password complexity rules the instance has.
 * @returns {string}
 */
function unusablePassword() {
  return `Aa1!${crypto.randomBytes(24).toString("base64url")}`;
}

/**
 * Finds or creates the AnythingLLM user for a verified OIDC identity.
 *
 * 1. A user already linked to this issuer + subject.
 * 2. If email linking is on, the user whose username is the verified email,
 *    which is then linked so later sign ins don't depend on the email.
 * 3. If provisioning is on, a new user with the default role.
 *
 * @param {{issuer: string, claims: Object}} identity
 * @returns {Promise<{user: Object, created: boolean, linked: boolean}>}
 */
async function resolveOIDCUser({ issuer, claims }) {
  const { autoProvision, linkByEmail, defaultRole } = oidcConfig();
  const subject = claims.sub;

  const existing = await UserSsoIdentity.find({ issuer, subject });
  if (existing) {
    await UserSsoIdentity.touch(existing.id);
    return assertActive({ user: existing.user, created: false, linked: false });
  }

  const email = verifiedEmail(claims);
  if (linkByEmail && email) {
    const user = await User._get({ username: email });
    if (user) {
      assertActive({ user });
      await UserSsoIdentity.link({ userId: user.id, issuer, subject });
      return { user, created: false, linked: true };
    }
  }

  if (!autoProvision)
    throw new OIDCError(
      "There is no account for you on this instance. Ask an administrator to give you access.",
      "no_account"
    );

  const { user, error } = await User.create({
    username: await availableUsername(claims),
    password: unusablePassword(),
    role: defaultRole,
  });
  if (!user)
    throw new OIDCError(
      `Could not create your account: ${error}`,
      "provisioning_failed"
    );
  await UserSsoIdentity.link({ userId: user.id, issuer, subject });
  return { user, created: true, linked: false };
}

function assertActive(result) {
  if (result.user?.suspended)
    throw new OIDCError("Account suspended by admin.", "suspended");
  return result;
}

module.exports = {
  resolveOIDCUser,
  verifiedEmail,
  usernameCandidates,
};
