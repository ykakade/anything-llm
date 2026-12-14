/* eslint-env jest */
/**
 * Which AnythingLLM user a verified OIDC identity signs in as: a linked user,
 * a user matched by verified email (only when enabled), or a new user.
 */
const mockUsers = [];
const mockIdentities = [];

jest.mock("../../../models/user", () => {
  const { User: RealUser } = jest.requireActual("../../../models/user");
  return {
    User: {
      usernameRegex: RealUser.usernameRegex,
      _get: jest.fn(
        async ({ username }) =>
          mockUsers.find((user) => user.username === username) ?? null
      ),
      create: jest.fn(async ({ username, password, role }) => {
        if (role === "missing-role")
          return { user: null, error: `No role named "${role}" exists` };
        const user = { id: mockUsers.length + 1, username, password, role };
        mockUsers.push(user);
        return { user, error: null };
      }),
    },
  };
});

jest.mock("../../../models/userSsoIdentity", () => ({
  UserSsoIdentity: {
    find: jest.fn(async ({ issuer, subject }) => {
      const identity = mockIdentities.find(
        (row) => row.issuer === issuer && row.subject === subject
      );
      if (!identity) return null;
      return {
        ...identity,
        user: mockUsers.find((user) => user.id === identity.userId),
      };
    }),
    link: jest.fn(async (identity) => {
      const row = { id: mockIdentities.length + 1, ...identity };
      mockIdentities.push(row);
      return row;
    }),
    touch: jest.fn(async () => {}),
  },
}));

const { User } = require("../../../models/user");
const { UserSsoIdentity } = require("../../../models/userSsoIdentity");
const {
  resolveOIDCUser,
  verifiedEmail,
  usernameCandidates,
} = require("../../../utils/OIDC/users");

const ISSUER = "https://idp.example.com";
const claimsFor = (overrides = {}) => ({
  sub: "sub-1",
  email: "Jane.Doe@Example.com",
  email_verified: true,
  preferred_username: "jdoe",
  ...overrides,
});

describe("resolveOIDCUser", () => {
  const ORIGINAL_ENV = { ...process.env };

  beforeEach(() => {
    mockUsers.length = 0;
    mockIdentities.length = 0;
    jest.clearAllMocks();
    process.env = { ...ORIGINAL_ENV };
    delete process.env.OIDC_AUTO_PROVISION;
    delete process.env.OIDC_LINK_BY_EMAIL;
    delete process.env.OIDC_DEFAULT_ROLE;
  });

  afterAll(() => {
    process.env = ORIGINAL_ENV;
  });

  it("signs in the user already linked to the issuer and subject", async () => {
    mockUsers.push({ id: 7, username: "renamed-user", role: "manager" });
    mockIdentities.push({ id: 1, userId: 7, issuer: ISSUER, subject: "sub-1" });

    const result = await resolveOIDCUser({
      issuer: ISSUER,
      // The email changed at the provider, the subject didn't.
      claims: claimsFor({ email: "new@example.com" }),
    });
    expect(result).toMatchObject({ created: false, linked: false });
    expect(result.user.id).toBe(7);
    expect(UserSsoIdentity.touch).toHaveBeenCalledWith(1);
    expect(User.create).not.toHaveBeenCalled();
  });

  it("does not match the same subject from a different issuer", async () => {
    mockUsers.push({ id: 7, username: "someone", role: "admin" });
    mockIdentities.push({ id: 1, userId: 7, issuer: ISSUER, subject: "sub-1" });

    const result = await resolveOIDCUser({
      issuer: "https://other-idp.example.com",
      claims: claimsFor(),
    });
    expect(result.created).toBe(true);
    expect(result.user.id).not.toBe(7);
  });

  it("refuses suspended users", async () => {
    mockUsers.push({ id: 7, username: "jdoe", suspended: 1 });
    mockIdentities.push({ id: 1, userId: 7, issuer: ISSUER, subject: "sub-1" });
    await expect(
      resolveOIDCUser({ issuer: ISSUER, claims: claimsFor() })
    ).rejects.toMatchObject({ code: "suspended" });
  });

  it("creates a user with the default role and links the identity", async () => {
    process.env.OIDC_DEFAULT_ROLE = "manager";
    const result = await resolveOIDCUser({
      issuer: ISSUER,
      claims: claimsFor(),
    });

    expect(result).toMatchObject({ created: true, linked: false });
    expect(result.user).toMatchObject({
      username: "jane.doe@example.com",
      role: "manager",
    });
    expect(result.user.password.length).toBeGreaterThan(30);
    expect(mockIdentities).toEqual([
      expect.objectContaining({
        userId: result.user.id,
        issuer: ISSUER,
        subject: "sub-1",
      }),
    ]);
  });

  it("never takes over an existing account with the same username", async () => {
    mockUsers.push({ id: 1, username: "jane.doe@example.com", role: "admin" });
    mockUsers.push({ id: 2, username: "jdoe", role: "admin" });

    const result = await resolveOIDCUser({
      issuer: ISSUER,
      claims: claimsFor(),
    });
    expect(result.created).toBe(true);
    expect(result.user.id).toBe(3);
    // Falls through the candidates: verified email, preferred_username, email local part.
    expect(result.user.username).toBe("jane.doe");
  });

  it("adds a suffix when every candidate username is taken", async () => {
    mockUsers.push({ id: 1, username: "jdoe" });
    const result = await resolveOIDCUser({
      issuer: ISSUER,
      claims: { sub: "sub-1", preferred_username: "jdoe" },
    });
    expect(result.user.username).toMatch(/^jdoe-[0-9a-f]{4}$/);
  });

  it("only signs in linked users when provisioning is off", async () => {
    process.env.OIDC_AUTO_PROVISION = "false";
    await expect(
      resolveOIDCUser({ issuer: ISSUER, claims: claimsFor() })
    ).rejects.toMatchObject({ code: "no_account" });
    expect(User.create).not.toHaveBeenCalled();
  });

  it("reports a default role that no longer exists", async () => {
    process.env.OIDC_DEFAULT_ROLE = "missing-role";
    await expect(
      resolveOIDCUser({ issuer: ISSUER, claims: claimsFor() })
    ).rejects.toMatchObject({ code: "provisioning_failed" });
    expect(mockIdentities).toHaveLength(0);
  });

  describe("linking by email", () => {
    beforeEach(() => {
      mockUsers.push({ id: 5, username: "jane.doe@example.com", role: "admin" });
    });

    it("is off unless enabled", async () => {
      const result = await resolveOIDCUser({
        issuer: ISSUER,
        claims: claimsFor(),
      });
      expect(result.created).toBe(true);
      expect(result.user.id).not.toBe(5);
    });

    it("links the user whose username is the verified email", async () => {
      process.env.OIDC_LINK_BY_EMAIL = "true";
      const result = await resolveOIDCUser({
        issuer: ISSUER,
        claims: claimsFor(),
      });
      expect(result).toMatchObject({ created: false, linked: true });
      expect(result.user.id).toBe(5);
      expect(mockIdentities[0]).toMatchObject({ userId: 5, subject: "sub-1" });
    });

    it("never links on an unverified email", async () => {
      process.env.OIDC_LINK_BY_EMAIL = "true";
      for (const email_verified of [false, undefined, "false"]) {
        const result = await resolveOIDCUser({
          issuer: ISSUER,
          claims: claimsFor({ sub: `sub-${email_verified}`, email_verified }),
        });
        expect(result.linked).toBe(false);
        expect(result.user.id).not.toBe(5);
      }
    });

    it("won't link a suspended user", async () => {
      process.env.OIDC_LINK_BY_EMAIL = "true";
      mockUsers[0].suspended = 1;
      await expect(
        resolveOIDCUser({ issuer: ISSUER, claims: claimsFor() })
      ).rejects.toMatchObject({ code: "suspended" });
      expect(mockIdentities).toHaveLength(0);
    });
  });
});

describe("claims helpers", () => {
  it("only trusts a verified email", () => {
    expect(verifiedEmail({ email: "A@B.co", email_verified: true })).toBe(
      "a@b.co"
    );
    // AWS Cognito sends the flag as a string.
    expect(verifiedEmail({ email: "a@b.co", email_verified: "true" })).toBe(
      "a@b.co"
    );
    expect(verifiedEmail({ email: "a@b.co" })).toBeNull();
    expect(verifiedEmail({ email: "a@b.co", email_verified: false })).toBeNull();
  });

  it("turns claims into valid usernames", () => {
    expect(
      usernameCandidates({
        email: "Jane@Example.com",
        preferred_username: "Jane Doe",
        name: "Jane Doe",
      })
    ).toEqual(["jane.doe", "jane"]);
    expect(usernameCandidates({ preferred_username: "123-Ünïcode" })).toEqual([
      "ncode",
    ]);
    expect(usernameCandidates({ sub: "x" })).toEqual(["user"]);
  });
});
