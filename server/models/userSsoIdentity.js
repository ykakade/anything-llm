const prisma = require("../utils/prisma");

/**
 * Links an AnythingLLM user to an identity asserted by an OpenID Connect
 * provider. Per the OIDC spec, the `iss` + `sub` pair is the only stable and
 * unique identifier for an end-user, so that pair is what we match on - never
 * the email or username claims, which the user or the provider can change.
 *
 * @typedef {Object} UserSsoIdentity
 * @property {number} id
 * @property {number} userId
 * @property {string} issuer
 * @property {string} subject
 * @property {Date} createdAt
 * @property {Date|null} lastLoginAt
 */
const UserSsoIdentity = {
  /**
   * Finds the identity for an issuer + subject pair, with its user.
   * @param {{issuer: string, subject: string}} identity
   * @returns {Promise<(UserSsoIdentity & {user: import("@prisma/client").users})|null>}
   */
  find: async function ({ issuer, subject }) {
    try {
      return await prisma.user_sso_identities.findUnique({
        where: {
          issuer_subject: { issuer: String(issuer), subject: String(subject) },
        },
        include: { user: true },
      });
    } catch (error) {
      console.error("FAILED TO FIND SSO IDENTITY.", error.message);
      return null;
    }
  },

  /**
   * Links an issuer + subject pair to a user.
   * @param {{userId: number, issuer: string, subject: string}} identity
   * @returns {Promise<UserSsoIdentity>}
   */
  link: async function ({ userId, issuer, subject }) {
    return await prisma.user_sso_identities.create({
      data: {
        userId: Number(userId),
        issuer: String(issuer),
        subject: String(subject),
        lastLoginAt: new Date(),
      },
    });
  },

  /**
   * Records a successful sign in with an identity.
   * @param {number} id
   * @returns {Promise<void>}
   */
  touch: async function (id) {
    try {
      await prisma.user_sso_identities.update({
        where: { id: Number(id) },
        data: { lastLoginAt: new Date() },
      });
    } catch (error) {
      console.error("FAILED TO UPDATE SSO IDENTITY.", error.message);
    }
  },
};

module.exports = { UserSsoIdentity };
