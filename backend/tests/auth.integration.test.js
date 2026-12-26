const { describe, it, before, after, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const express = require("express");
const cookieParser = require("cookie-parser");
const mongoose = require("mongoose");
const jwt = require("jsonwebtoken");
const { MongoMemoryServer } = require("mongodb-memory-server");

// Capture original MONGODB_URI before overriding with isolated test DB URI
const originalRestaurantUri = process.env.MONGODB_URI;

process.env.NODE_ENV = "test";
process.env.PORT = "5099";
process.env.CLIENT_URL = "http://localhost:3000";
process.env.JWT_ACCESS_SECRET = "isolated_test_access_secret_min_32_chars_123";
process.env.JWT_REFRESH_SECRET = "isolated_test_refresh_secret_min_32_chars_456";
process.env.JWT_ACCESS_EXPIRES_IN = "15m";
process.env.JWT_REFRESH_EXPIRES_IN = "7d";
process.env.JWT_ISSUER = "al-nawab-api";
process.env.JWT_AUDIENCE = "al-nawab-clients";
process.env.BCRYPT_SALT_ROUNDS = "10";
process.env.COOKIE_SECURE = "false";
process.env.COOKIE_SAME_SITE = "lax";

const { connectDB, disconnectDB } = require("../src/config/db");
const { ROLES, PERMISSIONS } = require("../src/constants/roles");
const User = require("../src/models/User");
const { Session } = require("../src/models/Session");
const PasswordResetToken = require("../src/models/PasswordResetToken");
const { sha256, generateRandomToken } = require("../src/utils/crypto");
const apiRoutes = require("../src/routes/index.routes");
const notFoundMiddleware = require("../src/middleware/notFound.middleware");
const errorMiddleware = require("../src/middleware/error.middleware");
const {
  authenticate,
  authorizeRoles,
  authorizePermissions,
} = require("../src/middleware/auth.middleware");
const { provisionSuperAdmin } = require("../src/scripts/provisionSuperAdmin");

function createTestServerApp() {
  const testApp = express();
  testApp.use(express.json({ limit: "100kb" }));
  testApp.use(cookieParser());
  testApp.use("/api", apiRoutes);

  // Isolated test-only RBAC verification routes (never exposed in production app.js)
  testApp.get(
    "/api/test/rbac/super-admin",
    authenticate,
    authorizeRoles(ROLES.SUPER_ADMIN),
    (req, res) => res.json({ success: true, role: req.user.role })
  );
  testApp.get(
    "/api/test/rbac/kitchen",
    authenticate,
    authorizePermissions(PERMISSIONS.KITCHEN_QUEUE_READ),
    (req, res) => res.json({ success: true, role: req.user.role })
  );
  testApp.get(
    "/api/test/rbac/waiter",
    authenticate,
    authorizePermissions(PERMISSIONS.TABLES_ASSIGN),
    (req, res) => res.json({ success: true, role: req.user.role })
  );
  testApp.get(
    "/api/test/rbac/delivery",
    authenticate,
    authorizePermissions(PERMISSIONS.DELIVERY_STATUS_UPDATE),
    (req, res) => res.json({ success: true, role: req.user.role })
  );
  testApp.get(
    "/api/test/rbac/manager",
    authenticate,
    authorizePermissions(PERMISSIONS.ANALYTICS_READ),
    (req, res) => res.json({ success: true, role: req.user.role })
  );

  testApp.use(notFoundMiddleware);
  testApp.use(errorMiddleware);
  return testApp;
}

function parseSetCookies(setCookieHeaders) {
  const parsed = {};
  for (const raw of setCookieHeaders || []) {
    const [pair] = raw.split(";");
    const idx = pair.indexOf("=");
    if (idx > 0) {
      parsed[pair.slice(0, idx).trim()] = decodeURIComponent(
        pair.slice(idx + 1).trim()
      );
    }
  }
  return parsed;
}

async function requestJson(
  baseUrl,
  path,
  { method = "GET", body, headers = {} } = {}
) {
  const opts = { method, headers: { ...headers } };
  if (body !== undefined) {
    opts.body = JSON.stringify(body);
    opts.headers["Content-Type"] = "application/json";
  }
  const res = await fetch(`${baseUrl}${path}`, opts);
  const rawSetCookies =
    typeof res.headers.getSetCookie === "function"
      ? res.headers.getSetCookie()
      : [];
  const json = await res.json();
  return {
    status: res.status,
    json,
    cookies: parseSetCookies(rawSetCookies),
    rawSetCookies,
  };
}

let mongoServer = null;
let httpServer = null;
let baseUrl = "";
let testIpCounter = 1;

function nextTestHeaders(extra = {}) {
  testIpCounter += 1;
  return {
    "X-Forwarded-For": `10.0.0.${(testIpCounter % 250) + 1}`,
    ...extra,
  };
}

describe("AL-NAWAB Phase 2.1 MongoDB Auth & RBAC Integration Suite", () => {
  before(async () => {
    let testUri = process.env.MONGODB_TEST_URI;

    if (!testUri) {
      mongoServer = await MongoMemoryServer.create();
      testUri = mongoServer.getUri();
    }

    if (originalRestaurantUri) {
      assert.notEqual(
        testUri,
        originalRestaurantUri,
        "Integration tests must never connect to the real restaurant database"
      );
    }

    process.env.MONGODB_URI = testUri;
    await connectDB(testUri);
    await Promise.all([
      User.init(),
      Session.init(),
      PasswordResetToken.init(),
    ]);

    const testApp = createTestServerApp();
    // Respect X-Forwarded-For in test server so each scenario avoids cross-test rate-limit bleed
    testApp.set("trust proxy", 1);
    httpServer = http.createServer(testApp);
    await new Promise((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
    baseUrl = `http://127.0.0.1:${httpServer.address().port}`;
  });

  after(async () => {
    await Promise.all([
      User.deleteMany({}),
      Session.deleteMany({}),
      PasswordResetToken.deleteMany({}),
    ]);

    if (httpServer) {
      await new Promise((resolve) => httpServer.close(resolve));
    }
    await disconnectDB();
    if (mongoServer) {
      await mongoServer.stop();
    }
  });

  beforeEach(async () => {
    await Promise.all([
      User.deleteMany({}),
      Session.deleteMany({}),
      PasswordResetToken.deleteMany({}),
    ]);
  });

  it("verifies MongoDB unique and TTL indexes exist", async () => {
    const [userIndexes, sessionIndexes, resetIndexes] = await Promise.all([
      User.collection.indexes(),
      Session.collection.indexes(),
      PasswordResetToken.collection.indexes(),
    ]);

    const emailIdx = userIndexes.find((idx) => idx.key?.email === 1);
    assert.equal(emailIdx?.unique, true);

    const phoneIdx = userIndexes.find((idx) => idx.key?.phone === 1);
    assert.equal(phoneIdx?.unique, true);
    assert.equal(phoneIdx?.sparse, true);

    const sessionTtl = sessionIndexes.find((idx) => idx.key?.expiresAt === 1);
    assert.equal(sessionTtl?.expireAfterSeconds, 0);

    const resetTtl = resetIndexes.find((idx) => idx.key?.expiresAt === 1);
    assert.equal(resetTtl?.expireAfterSeconds, 0);
  });

  it("registers customer, hashes password, enforces CUSTOMER role, and blocks duplicates", async () => {
    const reg = await requestJson(baseUrl, "/api/auth/register", {
      method: "POST",
      headers: nextTestHeaders(),
      body: {
        fullName: "Aarav Khan",
        email: "Aarav@Example.com",
        phone: "9876543210",
        password: "Password123",
        role: "SUPER_ADMIN",
        clientType: "web",
      },
    });

    assert.equal(reg.status, 201);
    assert.equal(reg.json.data.user.role, "CUSTOMER");
    assert.equal(reg.json.data.user.email, "aarav@example.com");
    assert.equal(reg.json.data.user.phone, "+919876543210");
    assert.equal(reg.json.data.user.password, undefined);
    assert.equal(reg.json.data.tokens, undefined);

    const persisted = await User.findById(reg.json.data.user.id).select(
      "+password"
    );
    assert.ok(persisted);
    assert.notEqual(persisted.password, "Password123");
    assert.equal(await persisted.comparePassword("Password123"), true);

    // Ordinary query must exclude password
    const ordinary = await User.findById(reg.json.data.user.id).lean();
    assert.equal(ordinary.password, undefined);

    // Duplicate email rejected
    const dupEmail = await requestJson(baseUrl, "/api/auth/register", {
      method: "POST",
      headers: nextTestHeaders(),
      body: {
        fullName: "Other",
        email: "aarav@example.com",
        phone: "9876543211",
        password: "Password123",
      },
    });
    assert.equal(dupEmail.status, 409);

    // Duplicate phone rejected even with +91 formatting
    const dupPhone = await requestJson(baseUrl, "/api/auth/register", {
      method: "POST",
      headers: nextTestHeaders(),
      body: {
        fullName: "Other",
        email: "other@example.com",
        phone: "+91 98765 43210",
        password: "Password123",
      },
    });
    assert.equal(dupPhone.status, 409);
  });

  it("enforces web HttpOnly cookies, paths, CSRF protection, and /api/auth/me", async () => {
    const reg = await requestJson(baseUrl, "/api/auth/register", {
      method: "POST",
      headers: nextTestHeaders(),
      body: {
        fullName: "Web Guest",
        email: "web@example.com",
        phone: "9876543212",
        password: "Password123",
      },
    });

    assert.equal(reg.status, 201);
    assert.ok(reg.cookies.al_nawab_access);
    assert.ok(reg.cookies.al_nawab_refresh);
    assert.ok(reg.cookies.al_nawab_csrf);
    assert.ok(
      reg.rawSetCookies.some(
        (c) =>
          c.includes("al_nawab_access=") &&
          c.includes("HttpOnly") &&
          c.includes("Path=/api")
      )
    );
    assert.ok(
      reg.rawSetCookies.some(
        (c) =>
          c.includes("al_nawab_refresh=") &&
          c.includes("HttpOnly") &&
          c.includes("Path=/api/auth")
      )
    );

    const cookieHeader = `al_nawab_access=${reg.cookies.al_nawab_access}; al_nawab_refresh=${reg.cookies.al_nawab_refresh}`;

    const me = await requestJson(baseUrl, "/api/auth/me", {
      headers: nextTestHeaders({ Cookie: cookieHeader }),
    });
    assert.equal(me.status, 200);
    assert.equal(me.json.data.user.email, "web@example.com");

    // Missing CSRF token must be rejected on state-changing web requests
    const missingCsrf = await requestJson(baseUrl, "/api/auth/refresh", {
      method: "POST",
      headers: nextTestHeaders({ Cookie: cookieHeader }),
    });
    assert.equal(missingCsrf.status, 403);

    const invalidCsrf = await requestJson(baseUrl, "/api/auth/logout-all", {
      method: "POST",
      headers: nextTestHeaders({
        Cookie: cookieHeader,
        "X-CSRF-Token": "wrong-csrf-token",
      }),
    });
    assert.equal(invalidCsrf.status, 403);

    // Valid CSRF token succeeds on refresh and rotates cookies
    const validRefresh = await requestJson(baseUrl, "/api/auth/refresh", {
      method: "POST",
      headers: nextTestHeaders({
        Cookie: cookieHeader,
        "X-CSRF-Token": reg.json.data.csrfToken,
      }),
    });
    assert.equal(validRefresh.status, 200);
    assert.equal(validRefresh.json.data.tokens, undefined);
    assert.notEqual(
      validRefresh.cookies.al_nawab_refresh,
      reg.cookies.al_nawab_refresh
    );

    // Logout clears cookies and revokes session in MongoDB
    const newCookieHeader = `al_nawab_access=${validRefresh.cookies.al_nawab_access}; al_nawab_refresh=${validRefresh.cookies.al_nawab_refresh}`;
    const logout = await requestJson(baseUrl, "/api/auth/logout", {
      method: "POST",
      headers: nextTestHeaders({
        Cookie: newCookieHeader,
        "X-CSRF-Token": validRefresh.json.data.csrfToken,
      }),
    });
    assert.equal(logout.status, 200);

    const meAfterLogout = await requestJson(baseUrl, "/api/auth/me", {
      headers: nextTestHeaders({
        Cookie: `al_nawab_access=${validRefresh.cookies.al_nawab_access}`,
      }),
    });
    assert.equal(meAfterLogout.status, 401);
  });

  it("supports mobile bearer auth and isolates web vs mobile sessions", async () => {
    const mobileReg = await requestJson(baseUrl, "/api/auth/register", {
      method: "POST",
      headers: nextTestHeaders(),
      body: {
        fullName: "Mobile Guest",
        email: "mobile@example.com",
        phone: "9876543213",
        password: "Password123",
        clientType: "mobile",
      },
    });

    assert.equal(mobileReg.status, 201);
    assert.equal(mobileReg.rawSetCookies.length, 0);
    const { accessToken, refreshToken } = mobileReg.json.data.tokens;
    assert.ok(accessToken && refreshToken);

    // Raw refresh token must NOT be persisted in MongoDB
    const dbSession = await Session.findOne({
      user: mobileReg.json.data.user.id,
    }).select("+refreshTokenHash");
    assert.ok(dbSession);
    assert.equal(dbSession.refreshTokenHash, sha256(refreshToken));
    assert.notEqual(dbSession.refreshTokenHash, refreshToken);

    // Cross-channel isolation: mobile session cannot be refreshed as web
    const crossRefresh = await requestJson(baseUrl, "/api/auth/refresh", {
      method: "POST",
      headers: nextTestHeaders(),
      body: { refreshToken, clientType: "web" },
    });
    assert.equal(crossRefresh.status, 403);

    // Cross-channel isolation: mobile refresh token cannot be sent via web cookie
    const fakeWebCookie = await requestJson(baseUrl, "/api/auth/refresh", {
      method: "POST",
      headers: nextTestHeaders({
        Cookie: `al_nawab_refresh=${refreshToken}`,
      }),
    });
    assert.equal(fakeWebCookie.status, 403);

    // Expired token rejected
    const expiredToken = jwt.sign(
      {
        role: "CUSTOMER",
        sid: dbSession._id.toString(),
        tv: 0,
        type: "access",
      },
      process.env.JWT_ACCESS_SECRET,
      {
        subject: mobileReg.json.data.user.id,
        expiresIn: -5,
        issuer: "al-nawab-api",
        audience: "al-nawab-clients",
      }
    );
    const expRes = await requestJson(baseUrl, "/api/auth/me", {
      headers: nextTestHeaders({ Authorization: `Bearer ${expiredToken}` }),
    });
    assert.equal(expRes.status, 401);
  });

  it("handles concurrent refresh safely (CAS) and revokes on reuse outside grace window", async () => {
    const reg = await requestJson(baseUrl, "/api/auth/register", {
      method: "POST",
      headers: nextTestHeaders(),
      body: {
        fullName: "Concurrent User",
        email: "concurrent@example.com",
        phone: "9876543214",
        password: "Password123",
        clientType: "mobile",
      },
    });
    const oldRefresh = reg.json.data.tokens.refreshToken;

    // Fire two simultaneous refresh calls with the exact same refresh token
    const [resA, resB] = await Promise.all([
      requestJson(baseUrl, "/api/auth/refresh", {
        method: "POST",
        headers: nextTestHeaders(),
        body: { refreshToken: oldRefresh, clientType: "mobile" },
      }),
      requestJson(baseUrl, "/api/auth/refresh", {
        method: "POST",
        headers: nextTestHeaders(),
        body: { refreshToken: oldRefresh, clientType: "mobile" },
      }),
    ]);

    const statuses = [resA.status, resB.status].sort();
    assert.deepEqual(statuses, [200, 409]);

    const winner = resA.status === 200 ? resA : resB;
    const newestRefresh = winner.json.data.tokens.refreshToken;

    // Confirm session is still active and winner's newest refresh token works
    const nextRefresh = await requestJson(baseUrl, "/api/auth/refresh", {
      method: "POST",
      headers: nextTestHeaders(),
      body: { refreshToken: newestRefresh, clientType: "mobile" },
    });
    assert.equal(nextRefresh.status, 200);

    // Simulate grace window expiration and replay oldRefresh -> must revoke session (401)
    await Session.updateMany(
      { user: reg.json.data.user.id },
      { $set: { previousTokenGraceUntil: new Date(Date.now() - 1000) } }
    );
    const reuse = await requestJson(baseUrl, "/api/auth/refresh", {
      method: "POST",
      headers: nextTestHeaders(),
      body: { refreshToken: oldRefresh, clientType: "mobile" },
    });
    assert.equal(reuse.status, 401);

    const sessionAfterReuse = await Session.findOne({
      user: reg.json.data.user.id,
    });
    assert.ok(sessionAfterReuse.revokedAt);
    assert.equal(
      sessionAfterReuse.revokedReason,
      "refresh_token_reuse_detected"
    );
  });

  it("supports logout-all, forgot/reset-password, change-password, and lockout recovery", async () => {
    const reg = await requestJson(baseUrl, "/api/auth/register", {
      method: "POST",
      headers: nextTestHeaders(),
      body: {
        fullName: "Security User",
        email: "security@example.com",
        phone: "9876543215",
        password: "Password123",
        clientType: "mobile",
      },
    });
    const userId = reg.json.data.user.id;

    const secondLogin = await requestJson(baseUrl, "/api/auth/login", {
      method: "POST",
      headers: nextTestHeaders(),
      body: {
        email: "security@example.com",
        password: "Password123",
        clientType: "mobile",
      },
    });
    assert.equal(secondLogin.status, 200);

    const logoutAll = await requestJson(baseUrl, "/api/auth/logout-all", {
      method: "POST",
      headers: nextTestHeaders({
        Authorization: `Bearer ${reg.json.data.tokens.accessToken}`,
      }),
    });
    assert.equal(logoutAll.status, 200);

    const secondSessionMe = await requestJson(baseUrl, "/api/auth/me", {
      headers: nextTestHeaders({
        Authorization: `Bearer ${secondLogin.json.data.tokens.accessToken}`,
      }),
    });
    assert.equal(secondSessionMe.status, 401);

    // Forgot-password generic non-enumerating response
    const forgotMissing = await requestJson(baseUrl, "/api/auth/forgot-password", {
      method: "POST",
      headers: nextTestHeaders(),
      body: { email: "nobody@example.com" },
    });
    assert.equal(forgotMissing.status, 200);
    assert.equal(forgotMissing.json.data.deliveryConfigured, false);

    // Expired reset token fails; valid reset token works once and revokes sessions
    const expiredRaw = generateRandomToken(32);
    await PasswordResetToken.create({
      user: userId,
      tokenHash: sha256(expiredRaw),
      expiresAt: new Date(Date.now() - 60_000),
    });
    assert.equal(
      (
        await requestJson(baseUrl, "/api/auth/reset-password", {
          method: "POST",
          headers: nextTestHeaders(),
          body: { token: expiredRaw, newPassword: "NewPassword123" },
        })
      ).status,
      400
    );

    const validRaw = generateRandomToken(32);
    await PasswordResetToken.create({
      user: userId,
      tokenHash: sha256(validRaw),
      expiresAt: new Date(Date.now() + 15 * 60_000),
    });
    assert.equal(
      (
        await requestJson(baseUrl, "/api/auth/reset-password", {
          method: "POST",
          headers: nextTestHeaders(),
          body: { token: validRaw, newPassword: "NewPassword123" },
        })
      ).status,
      200
    );
    assert.equal(
      (
        await requestJson(baseUrl, "/api/auth/reset-password", {
          method: "POST",
          headers: nextTestHeaders(),
          body: { token: validRaw, newPassword: "OtherPassword123" },
        })
      ).status,
      400
    );

    // Account lockout after 5 wrong attempts & recovery after lockout expiry
    for (let i = 0; i < 5; i += 1) {
      const fail = await requestJson(baseUrl, "/api/auth/login", {
        method: "POST",
        headers: nextTestHeaders(),
        body: {
          email: "security@example.com",
          password: "WrongPassword1",
          clientType: "mobile",
        },
      });
      assert.equal(fail.status, 401);
    }

    const locked = await requestJson(baseUrl, "/api/auth/login", {
      method: "POST",
      headers: nextTestHeaders(),
      body: {
        email: "security@example.com",
        password: "NewPassword123",
        clientType: "mobile",
      },
    });
    assert.equal(locked.status, 429);

    // Expire lockUntil and verify counter resets cleanly rather than locking on 1st typo
    await User.updateOne(
      { _id: userId },
      { $set: { lockUntil: new Date(Date.now() - 1000) } }
    );
    const postExpiryTypo = await requestJson(baseUrl, "/api/auth/login", {
      method: "POST",
      headers: nextTestHeaders(),
      body: {
        email: "security@example.com",
        password: "WrongPassword1",
        clientType: "mobile",
      },
    });
    assert.equal(postExpiryTypo.status, 401);
    const userAfterTypo = await User.findById(userId).select(
      "+failedLoginAttempts +lockUntil"
    );
    assert.equal(userAfterTypo.failedLoginAttempts, 1);
    assert.equal(userAfterTypo.lockUntil, null);

    // Valid login recovers and resets counter
    const recoveredLogin = await requestJson(baseUrl, "/api/auth/login", {
      method: "POST",
      headers: nextTestHeaders(),
      body: {
        email: "security@example.com",
        password: "NewPassword123",
        clientType: "mobile",
      },
    });
    assert.equal(recoveredLogin.status, 200);

    // Authenticated change-password revokes session
    const changeRes = await requestJson(baseUrl, "/api/auth/change-password", {
      method: "POST",
      headers: nextTestHeaders({
        Authorization: `Bearer ${recoveredLogin.json.data.tokens.accessToken}`,
      }),
      body: {
        currentPassword: "NewPassword123",
        newPassword: "ChangedPassword123",
      },
    });
    assert.equal(changeRes.status, 200);
    assert.equal(
      (
        await requestJson(baseUrl, "/api/auth/me", {
          headers: nextTestHeaders({
            Authorization: `Bearer ${recoveredLogin.json.data.tokens.accessToken}`,
          }),
        })
      ).status,
      401
    );
  });

  it("enforces RBAC across all 6 roles, inactive users, and SUPER_ADMIN provisioning", async () => {
    // Unauthenticated returns 401
    assert.equal(
      (
        await requestJson(baseUrl, "/api/test/rbac/super-admin", {
          headers: nextTestHeaders(),
        })
      ).status,
      401
    );

    // Provision initial SUPER_ADMIN and verify duplicate prevention
    const audit = await provisionSuperAdmin({
      fullName: "Nawab Admin",
      email: "admin@example.com",
      phone: "9876543200",
      password: "Admin@Password123!",
    });
    assert.equal(audit.role, ROLES.SUPER_ADMIN);
    await assert.rejects(
      () =>
        provisionSuperAdmin({
          fullName: "Second Admin",
          email: "admin2@example.com",
          phone: "9876543201",
          password: "Admin@Password123!",
        }),
      /already exists/
    );

    const roleAccounts = [
      { role: ROLES.CUSTOMER, email: "r1@example.com", phone: "9876543202" },
      { role: ROLES.KITCHEN_STAFF, email: "r2@example.com", phone: "9876543203" },
      { role: ROLES.WAITER, email: "r3@example.com", phone: "9876543204" },
      { role: ROLES.DELIVERY_STAFF, email: "r4@example.com", phone: "9876543205" },
      { role: ROLES.MANAGER, email: "r5@example.com", phone: "9876543206" },
    ];

    const tokens = {};
    for (const acc of roleAccounts) {
      await User.create({
        fullName: `${acc.role} User`,
        email: acc.email,
        phone: acc.phone,
        password: "Password123",
        role: acc.role,
      });
      const login = await requestJson(baseUrl, "/api/auth/login", {
        method: "POST",
        headers: nextTestHeaders(),
        body: {
          email: acc.email,
          password: "Password123",
          clientType: "mobile",
        },
      });
      tokens[acc.role] = login.json.data.tokens.accessToken;
    }

    const adminLogin = await requestJson(baseUrl, "/api/auth/login", {
      method: "POST",
      headers: nextTestHeaders(),
      body: {
        email: "admin@example.com",
        password: "Admin@Password123!",
        clientType: "mobile",
      },
    });
    tokens[ROLES.SUPER_ADMIN] = adminLogin.json.data.tokens.accessToken;

    const matrix = [
      { path: "/api/test/rbac/super-admin", allow: [ROLES.SUPER_ADMIN] },
      {
        path: "/api/test/rbac/manager",
        allow: [ROLES.SUPER_ADMIN, ROLES.MANAGER],
      },
      {
        path: "/api/test/rbac/kitchen",
        allow: [ROLES.SUPER_ADMIN, ROLES.MANAGER, ROLES.KITCHEN_STAFF],
      },
      {
        path: "/api/test/rbac/waiter",
        allow: [ROLES.SUPER_ADMIN, ROLES.MANAGER, ROLES.WAITER],
      },
      {
        path: "/api/test/rbac/delivery",
        allow: [ROLES.SUPER_ADMIN, ROLES.DELIVERY_STAFF],
      },
    ];

    for (const { path, allow } of matrix) {
      for (const role of Object.values(ROLES)) {
        const res = await requestJson(baseUrl, path, {
          headers: nextTestHeaders({ Authorization: `Bearer ${tokens[role]}` }),
        });
        const expected = allow.includes(role) ? 200 : 403;
        assert.equal(
          res.status,
          expected,
          `Expected ${expected} for role ${role} on ${path}, got ${res.status}`
        );
      }
    }

    // Inactive user cannot access protected endpoints
    await User.updateOne(
      { _id: audit.userId },
      { $set: { isActive: false } }
    );
    const inactiveMe = await requestJson(baseUrl, "/api/auth/me", {
      headers: nextTestHeaders({
        Authorization: `Bearer ${tokens[ROLES.SUPER_ADMIN]}`,
      }),
    });
    assert.equal(inactiveMe.status, 403);
  });

  it("enforces strictAuthLimiter rate limit on repeated login attempts", async () => {
    const fixedIpHeaders = { "X-Forwarded-For": "198.51.100.77" };
    let hit429 = false;

    for (let i = 0; i < 12; i += 1) {
      const res = await requestJson(baseUrl, "/api/auth/login", {
        method: "POST",
        headers: fixedIpHeaders,
        body: {
          email: "nonexistent@example.com",
          password: "WrongPassword1",
          clientType: "mobile",
        },
      });
      if (res.status === 429) {
        hit429 = true;
        break;
      }
    }

    assert.equal(hit429, true);
  });
});
