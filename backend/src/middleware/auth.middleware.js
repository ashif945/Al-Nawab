const User = require("../models/User");
const { Session } = require("../models/Session");
const ApiError = require("../utils/ApiError");
const { getPermissionsForRole } = require("../constants/roles");
const { ACCESS_COOKIE_NAME } = require("../services/cookie.service");
const { verifyAccessToken } = require("../services/token.service");
const { sha256, safeTimingEqual } = require("../utils/crypto");

function extractAccessToken(req) {
  const authHeader = req.get("Authorization");
  if (authHeader && authHeader.startsWith("Bearer ")) {
    const token = authHeader.slice(7).trim();
    if (token) {
      return { token, authMethod: "bearer" };
    }
  }

  const cookieToken = req.cookies?.[ACCESS_COOKIE_NAME];
  if (cookieToken) {
    return { token: cookieToken, authMethod: "cookie" };
  }

  return null;
}

async function resolveAuthenticatedIdentity(token) {
  let decoded;
  try {
    decoded = verifyAccessToken(token);
  } catch (err) {
    if (err instanceof ApiError) throw err;
    throw new ApiError(401, "Invalid or expired access token");
  }

  const [user, session] = await Promise.all([
    User.findById(decoded.sub).select(
      "+passwordChangedAt +refreshTokenVersion"
    ),
    Session.findById(decoded.sid).select("+csrfTokenHash"),
  ]);

  if (!user) {
    throw new ApiError(401, "User account no longer exists");
  }

  if (!user.isActive) {
    throw new ApiError(403, "Account is deactivated");
  }

  if (user.changedPasswordAfter(decoded.iat)) {
    throw new ApiError(401, "Password was recently changed. Please log in again.");
  }

  if (decoded.tv !== user.refreshTokenVersion) {
    throw new ApiError(401, "Session has been invalidated. Please log in again.");
  }

  if (
    !session ||
    session.user.toString() !== user._id.toString() ||
    session.revokedAt ||
    session.expiresAt <= new Date() ||
    session.refreshTokenVersion !== user.refreshTokenVersion
  ) {
    throw new ApiError(401, "Session is expired or has been revoked");
  }

  return {
    user: {
      ...user.toSafeJSON(),
      permissions: getPermissionsForRole(user.role),
    },
    sessionId: session._id.toString(),
    sessionCsrfHash: session.csrfTokenHash || null,
  };
}

async function authenticate(req, res, next) {
  try {
    const extracted = extractAccessToken(req);
    if (!extracted) {
      return next(new ApiError(401, "Authentication required"));
    }

    const identity = await resolveAuthenticatedIdentity(extracted.token);
    req.user = identity.user;
    req.sessionId = identity.sessionId;
    req.sessionCsrfHash = identity.sessionCsrfHash;
    req.authMethod = extracted.authMethod;

    return next();
  } catch (err) {
    return next(err);
  }
}

async function optionalAuthenticate(req, res, next) {
  const extracted = extractAccessToken(req);
  if (!extracted) {
    req.user = null;
    return next();
  }

  try {
    const identity = await resolveAuthenticatedIdentity(extracted.token);
    req.user = identity.user;
    req.sessionId = identity.sessionId;
    req.sessionCsrfHash = identity.sessionCsrfHash;
    req.authMethod = extracted.authMethod;
  } catch {
    req.user = null;
  }

  return next();
}

function authorizeRoles(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user) {
      return next(new ApiError(401, "Authentication required"));
    }

    if (!allowedRoles.includes(req.user.role)) {
      return next(
        new ApiError(403, "You do not have permission to access this resource")
      );
    }

    return next();
  };
}

function authorizePermissions(...requiredPermissions) {
  return (req, res, next) => {
    if (!req.user) {
      return next(new ApiError(401, "Authentication required"));
    }

    const userPermissions =
      req.user.permissions || getPermissionsForRole(req.user.role);

    const hasAll = requiredPermissions.every((permission) =>
      userPermissions.includes(permission)
    );

    if (!hasAll) {
      return next(
        new ApiError(403, "Insufficient permissions for this operation")
      );
    }

    return next();
  };
}

const SAFE_HTTP_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

function requireCsrf(req, res, next) {
  if (req.authMethod !== "cookie" || SAFE_HTTP_METHODS.has(req.method)) {
    return next();
  }

  const headerToken = req.get("X-CSRF-Token");
  if (
    !headerToken ||
    !req.sessionCsrfHash ||
    !safeTimingEqual(sha256(headerToken), req.sessionCsrfHash)
  ) {
    return next(new ApiError(403, "Invalid or missing CSRF token"));
  }

  return next();
}

module.exports = {
  authenticate,
  optionalAuthenticate,
  authorizeRoles,
  authorizePermissions,
  requireCsrf,
};
