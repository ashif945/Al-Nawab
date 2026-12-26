const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const User = require("../models/User");
const { Session, CLIENT_TYPES } = require("../models/Session");
const PasswordResetToken = require("../models/PasswordResetToken");
const ApiError = require("../utils/ApiError");
const { ROLES, getPermissionsForRole } = require("../constants/roles");
const { getRuntimeConfig } = require("../config/env");
const { normalizeEmail, normalizePhone } = require("../utils/normalize");
const {
  sha256,
  generateRandomToken,
  safeTimingEqual,
} = require("../utils/crypto");
const {
  signAccessToken,
  signRefreshToken,
  verifyRefreshToken,
} = require("./token.service");
const notificationService = require("./notification.service");

const MAX_FAILED_LOGIN_ATTEMPTS = 5;
const ACCOUNT_LOCK_DURATION_MS = 15 * 60 * 1000;
const REFRESH_GRACE_WINDOW_MS = 10 * 1000;
const PASSWORD_RESET_EXPIRY_MS = 15 * 60 * 1000;
// Pre-computed dummy bcrypt hash used for constant-time comparison when user is not found
const DUMMY_BCRYPT_HASH =
  "$2b$10$CwTycUXWue0Thq9StjUM0uJ8u1q7oX6J8jM1mQkP6R1m4n8m3lY9K";

async function createUserSession(user, clientType, meta = {}) {
  const { jwt } = getRuntimeConfig();
  const sessionId = new mongoose.Types.ObjectId();
  const refreshTokenVersion = user.refreshTokenVersion ?? 0;

  const refreshToken = signRefreshToken({
    userId: user._id,
    sessionId: sessionId.toString(),
    refreshTokenVersion,
  });

  const accessToken = signAccessToken({
    userId: user._id,
    role: user.role,
    sessionId: sessionId.toString(),
    refreshTokenVersion,
  });

  const csrfToken =
    clientType === CLIENT_TYPES.WEB ? generateRandomToken(24) : null;

  const session = await Session.create({
    _id: sessionId,
    user: user._id,
    clientType,
    refreshTokenHash: sha256(refreshToken),
    refreshTokenVersion,
    csrfTokenHash: csrfToken ? sha256(csrfToken) : null,
    userAgent: meta.userAgent ? String(meta.userAgent).slice(0, 300) : null,
    ipAddress: meta.ipAddress ? String(meta.ipAddress).slice(0, 64) : null,
    expiresAt: new Date(Date.now() + jwt.refreshExpiresMs),
    lastUsedAt: new Date(),
  });

  return {
    session,
    accessToken,
    refreshToken,
    csrfToken,
    expiresIn: jwt.accessExpiresIn,
    refreshExpiresIn: jwt.refreshExpiresIn,
  };
}

async function revokeAllUserSessions(userId, reason) {
  await Session.updateMany(
    { user: userId, revokedAt: null },
    {
      $set: {
        revokedAt: new Date(),
        revokedReason: reason,
      },
    }
  );
}

async function registerCustomer({
  fullName,
  email,
  phone,
  password,
  clientType = CLIENT_TYPES.WEB,
  meta = {},
}) {
  const normalizedEmail = normalizeEmail(email);
  const normalizedPhone = normalizePhone(phone);

  const [existingByEmail, existingByPhone] = await Promise.all([
    User.findOne({ email: normalizedEmail }).lean(),
    User.findOne({ phone: normalizedPhone }).lean(),
  ]);

  if (existingByEmail) {
    throw new ApiError(409, "An account with this email already exists", [
      { field: "email", message: "Email is already registered" },
    ]);
  }

  if (existingByPhone) {
    throw new ApiError(409, "An account with this phone number already exists", [
      { field: "phone", message: "Phone number is already registered" },
    ]);
  }

  // Public registration always enforces CUSTOMER role server-side
  const user = await User.create({
    fullName,
    email: normalizedEmail,
    phone: normalizedPhone,
    password,
    role: ROLES.CUSTOMER,
    isActive: true,
    lastLoginAt: new Date(),
  });

  const sessionBundle = await createUserSession(user, clientType, meta);
  const verificationNotice = await notificationService.sendVerificationNotice({
    userId: user._id,
    channel: "email",
  });

  return {
    user: user.toSafeJSON(),
    clientType,
    tokens: {
      accessToken: sessionBundle.accessToken,
      refreshToken: sessionBundle.refreshToken,
      tokenType: "Bearer",
      accessTokenExpiresIn: sessionBundle.expiresIn,
      refreshTokenExpiresIn: sessionBundle.refreshExpiresIn,
    },
    csrfToken: sessionBundle.csrfToken,
    verification: {
      emailVerificationRequired: !user.isEmailVerified,
      deliveryConfigured: verificationNotice.configured,
      delivered: verificationNotice.delivered,
    },
  };
}

async function loginUser({
  email,
  password,
  clientType = CLIENT_TYPES.WEB,
  meta = {},
}) {
  const normalizedEmail = normalizeEmail(email);

  const user = await User.findOne({ email: normalizedEmail }).select(
    "+password +refreshTokenVersion +failedLoginAttempts +lockUntil"
  );

  if (!user) {
    await bcrypt.compare(password, DUMMY_BCRYPT_HASH);
    throw new ApiError(401, "Invalid email or password");
  }

  if (!user.isActive) {
    throw new ApiError(403, "Account is deactivated. Please contact support.");
  }

  if (user.lockUntil && user.lockUntil > new Date()) {
    throw new ApiError(
      429,
      "Too many failed login attempts. Please try again later."
    );
  }

  const isPasswordValid = await user.comparePassword(password);

  if (!isPasswordValid) {
    // Reset failed counter baseline if a previous lockout window has already expired
    const baselineAttempts =
      user.lockUntil && user.lockUntil <= new Date()
        ? 0
        : user.failedLoginAttempts || 0;
    const nextAttempts = baselineAttempts + 1;
    const updateFields = {
      failedLoginAttempts: nextAttempts,
      lockUntil: null,
    };

    if (nextAttempts >= MAX_FAILED_LOGIN_ATTEMPTS) {
      updateFields.lockUntil = new Date(Date.now() + ACCOUNT_LOCK_DURATION_MS);
    }

    await User.updateOne({ _id: user._id }, { $set: updateFields });
    throw new ApiError(401, "Invalid email or password");
  }

  user.failedLoginAttempts = 0;
  user.lockUntil = null;
  user.lastLoginAt = new Date();
  await user.save({ validateBeforeSave: false });

  const sessionBundle = await createUserSession(user, clientType, meta);

  return {
    user: user.toSafeJSON(),
    clientType,
    tokens: {
      accessToken: sessionBundle.accessToken,
      refreshToken: sessionBundle.refreshToken,
      tokenType: "Bearer",
      accessTokenExpiresIn: sessionBundle.expiresIn,
      refreshTokenExpiresIn: sessionBundle.refreshExpiresIn,
    },
    csrfToken: sessionBundle.csrfToken,
  };
}

async function refreshSession({
  rawRefreshToken,
  authSource,
  requestedClientType,
  csrfToken,
  meta = {},
}) {
  if (!rawRefreshToken) {
    throw new ApiError(401, "Refresh token is required");
  }

  let decoded;
  try {
    decoded = verifyRefreshToken(rawRefreshToken);
  } catch (err) {
    if (err instanceof ApiError) throw err;
    throw new ApiError(401, "Invalid or expired refresh token");
  }

  const session = await Session.findById(decoded.sid).select(
    "+refreshTokenHash +previousRefreshTokenHash +csrfTokenHash"
  );

  if (!session) {
    throw new ApiError(401, "Session not found or expired");
  }

  if (session.revokedAt || session.expiresAt <= new Date()) {
    throw new ApiError(401, "Session has expired or been revoked");
  }

  // Prevent web cookie sessions from being refreshed as mobile JSON or vice versa
  if (authSource === "cookie" && session.clientType !== CLIENT_TYPES.WEB) {
    throw new ApiError(403, "Invalid client channel for this session");
  }

  if (requestedClientType && requestedClientType !== session.clientType) {
    throw new ApiError(403, "Client type mismatch for session refresh");
  }

  if (session.clientType === CLIENT_TYPES.WEB && session.csrfTokenHash) {
    if (!csrfToken || !safeTimingEqual(sha256(csrfToken), session.csrfTokenHash)) {
      throw new ApiError(403, "Invalid or missing CSRF token");
    }
  }

  const user = await User.findById(decoded.sub).select("+refreshTokenVersion");
  if (!user || !user.isActive) {
    throw new ApiError(401, "User account is unavailable or inactive");
  }

  if (
    decoded.tv !== user.refreshTokenVersion ||
    session.refreshTokenVersion !== user.refreshTokenVersion
  ) {
    throw new ApiError(401, "Session has been invalidated");
  }

  const incomingHash = sha256(rawRefreshToken);
  const now = new Date();

  const { jwt } = getRuntimeConfig();
  const newRefreshToken = signRefreshToken({
    userId: user._id,
    sessionId: session._id.toString(),
    refreshTokenVersion: user.refreshTokenVersion,
  });

  const newAccessToken = signAccessToken({
    userId: user._id,
    role: user.role,
    sessionId: session._id.toString(),
    refreshTokenVersion: user.refreshTokenVersion,
  });

  const nextCsrfToken =
    session.clientType === CLIENT_TYPES.WEB ? generateRandomToken(24) : null;

  const updateFields = {
    previousRefreshTokenHash: incomingHash,
    previousTokenGraceUntil: new Date(now.getTime() + REFRESH_GRACE_WINDOW_MS),
    refreshTokenHash: sha256(newRefreshToken),
    expiresAt: new Date(now.getTime() + jwt.refreshExpiresMs),
    lastUsedAt: now,
  };

  if (nextCsrfToken) {
    updateFields.csrfTokenHash = sha256(nextCsrfToken);
  }
  if (meta.userAgent) {
    updateFields.userAgent = String(meta.userAgent).slice(0, 300);
  }
  if (meta.ipAddress) {
    updateFields.ipAddress = String(meta.ipAddress).slice(0, 64);
  }

  // Atomic compare-and-swap prevents simultaneous refresh requests from double-rotating
  const rotatedSession = await Session.findOneAndUpdate(
    {
      _id: session._id,
      refreshTokenHash: incomingHash,
      revokedAt: null,
      expiresAt: { $gt: now },
    },
    { $set: updateFields },
    { returnDocument: "after" }
  );

  if (!rotatedSession) {
    const latestSession = await Session.findById(session._id).select(
      "+refreshTokenHash +previousRefreshTokenHash"
    );

    const withinGraceWindow =
      latestSession &&
      !latestSession.revokedAt &&
      latestSession.previousRefreshTokenHash &&
      safeTimingEqual(incomingHash, latestSession.previousRefreshTokenHash) &&
      latestSession.previousTokenGraceUntil &&
      latestSession.previousTokenGraceUntil > new Date();

    if (withinGraceWindow) {
      throw new ApiError(
        409,
        "Concurrent token refresh detected. Please retry with the latest credential."
      );
    }

    // Reuse outside grace window: revoke the compromised session atomically
    await Session.updateOne(
      { _id: session._id, revokedAt: null },
      {
        $set: {
          revokedAt: new Date(),
          revokedReason: "refresh_token_reuse_detected",
        },
      }
    );

    throw new ApiError(
      401,
      "Refresh token reuse detected. Session has been revoked."
    );
  }

  return {
    user: user.toSafeJSON(),
    clientType: rotatedSession.clientType,
    tokens: {
      accessToken: newAccessToken,
      refreshToken: newRefreshToken,
      tokenType: "Bearer",
      accessTokenExpiresIn: jwt.accessExpiresIn,
      refreshTokenExpiresIn: jwt.refreshExpiresIn,
    },
    csrfToken: nextCsrfToken,
  };
}

async function logoutSession({
  rawRefreshToken,
  sessionId,
  authSource,
  csrfToken,
}) {
  let targetSessionId = sessionId || null;

  if (!targetSessionId && rawRefreshToken) {
    try {
      const decoded = verifyRefreshToken(rawRefreshToken);
      targetSessionId = decoded.sid;
    } catch {
      return { revoked: false };
    }
  }

  if (!targetSessionId) {
    return { revoked: false };
  }

  const session = await Session.findById(targetSessionId).select(
    "+csrfTokenHash"
  );
  if (!session || session.revokedAt) {
    return { revoked: false };
  }

  if (authSource === "cookie" && session.clientType !== CLIENT_TYPES.WEB) {
    throw new ApiError(403, "Invalid client channel for session logout");
  }

  if (authSource === "body" && session.clientType !== CLIENT_TYPES.MOBILE) {
    throw new ApiError(403, "Invalid client channel for session logout");
  }

  if (authSource === "cookie" && session.csrfTokenHash) {
    if (!csrfToken || !safeTimingEqual(sha256(csrfToken), session.csrfTokenHash)) {
      throw new ApiError(403, "Invalid or missing CSRF token");
    }
  }

  session.revokedAt = new Date();
  session.revokedReason = "user_logout";
  await session.save();

  return { revoked: true };
}

async function logoutAllSessions({ userId }) {
  await User.updateOne(
    { _id: userId },
    { $inc: { refreshTokenVersion: 1 } }
  );
  await revokeAllUserSessions(userId, "logout_all");
}

async function requestPasswordReset({ email, ipAddress = null }) {
  const normalizedEmail = normalizeEmail(email);
  const user = await User.findOne({ email: normalizedEmail });

  if (!user || !user.isActive) {
    return {
      accepted: true,
      deliveryConfigured: notificationService.isEmailProviderConfigured(),
      delivered: false,
    };
  }

  // Invalidate previous unused reset tokens for this user
  await PasswordResetToken.updateMany(
    { user: user._id, usedAt: null },
    { $set: { usedAt: new Date() } }
  );

  const rawResetToken = generateRandomToken(32);
  await PasswordResetToken.create({
    user: user._id,
    tokenHash: sha256(rawResetToken),
    expiresAt: new Date(Date.now() + PASSWORD_RESET_EXPIRY_MS),
    createdByIp: ipAddress ? String(ipAddress).slice(0, 64) : null,
  });

  const notice = await notificationService.sendPasswordResetNotice({
    userId: user._id,
  });

  return {
    accepted: true,
    deliveryConfigured: notice.configured,
    delivered: notice.delivered,
  };
}

async function resetPassword({ token, newPassword }) {
  const tokenHash = sha256(token);

  // Atomic consume ensures single-use even under concurrent requests
  const resetRecord = await PasswordResetToken.findOneAndUpdate(
    {
      tokenHash,
      usedAt: null,
      expiresAt: { $gt: new Date() },
    },
    { $set: { usedAt: new Date() } },
    { returnDocument: "after" }
  );

  if (!resetRecord) {
    throw new ApiError(400, "Password reset token is invalid or has expired");
  }

  const user = await User.findById(resetRecord.user).select(
    "+password +refreshTokenVersion"
  );

  if (!user || !user.isActive) {
    throw new ApiError(400, "Unable to reset password for this account");
  }

  user.password = newPassword;
  user.refreshTokenVersion = (user.refreshTokenVersion || 0) + 1;
  user.failedLoginAttempts = 0;
  user.lockUntil = null;
  await user.save();

  await revokeAllUserSessions(user._id, "password_reset");
}

async function changePassword({ userId, currentPassword, newPassword }) {
  const user = await User.findById(userId).select(
    "+password +refreshTokenVersion"
  );

  if (!user || !user.isActive) {
    throw new ApiError(401, "User account is unavailable or inactive");
  }

  const matchesCurrent = await user.comparePassword(currentPassword);
  if (!matchesCurrent) {
    throw new ApiError(401, "Current password is incorrect");
  }

  if (currentPassword === newPassword) {
    throw new ApiError(
      400,
      "New password must be different from your current password"
    );
  }

  user.password = newPassword;
  user.refreshTokenVersion = (user.refreshTokenVersion || 0) + 1;
  await user.save();

  await revokeAllUserSessions(user._id, "password_changed");
}

async function getCurrentUser({ userId }) {
  const user = await User.findById(userId);
  if (!user || !user.isActive) {
    throw new ApiError(401, "User account is unavailable or inactive");
  }

  return {
    ...user.toSafeJSON(),
    permissions: getPermissionsForRole(user.role),
  };
}

module.exports = {
  registerCustomer,
  loginUser,
  refreshSession,
  logoutSession,
  logoutAllSessions,
  requestPasswordReset,
  resetPassword,
  changePassword,
  getCurrentUser,
};
