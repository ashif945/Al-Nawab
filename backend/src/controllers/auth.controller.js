const ApiError = require("../utils/ApiError");
const ApiResponse = require("../utils/ApiResponse");
const { CLIENT_TYPES } = require("../models/Session");
const authService = require("../services/auth.service");
const {
  REFRESH_COOKIE_NAME,
  setAuthCookies,
  clearAuthCookies,
} = require("../services/cookie.service");

function resolveClientType(req, bodyClientType) {
  if (bodyClientType) {
    return bodyClientType;
  }

  const headerType = req.get("X-Client-Type");
  if (!headerType) {
    return CLIENT_TYPES.WEB;
  }

  const normalized = headerType.trim().toLowerCase();
  if (normalized === CLIENT_TYPES.WEB || normalized === CLIENT_TYPES.MOBILE) {
    return normalized;
  }

  throw new ApiError(400, "Invalid X-Client-Type header; expected 'web' or 'mobile'");
}

function getRequestMeta(req) {
  return {
    userAgent: req.get("User-Agent") || null,
    ipAddress: req.ip || req.socket?.remoteAddress || null,
  };
}

function formatAuthPayload(res, result) {
  if (result.clientType === CLIENT_TYPES.WEB) {
    setAuthCookies(res, {
      accessToken: result.tokens.accessToken,
      refreshToken: result.tokens.refreshToken,
      csrfToken: result.csrfToken,
    });

    const data = {
      user: result.user,
      clientType: result.clientType,
      csrfToken: result.csrfToken,
    };

    if (result.verification) {
      data.verification = result.verification;
    }

    return data;
  }

  // Mobile clients receive access and refresh tokens for secure device storage
  const data = {
    user: result.user,
    clientType: result.clientType,
    tokens: result.tokens,
  };

  if (result.verification) {
    data.verification = result.verification;
  }

  return data;
}

async function register(req, res) {
  const { fullName, email, phone, password, clientType } = req.validated.body;
  const resolvedClientType = resolveClientType(req, clientType);

  const result = await authService.registerCustomer({
    fullName,
    email,
    phone,
    password,
    clientType: resolvedClientType,
    meta: getRequestMeta(req),
  });

  const data = formatAuthPayload(res, result);
  return new ApiResponse(201, data, "Registration successful").send(res);
}

async function login(req, res) {
  const { email, password, clientType } = req.validated.body;
  const resolvedClientType = resolveClientType(req, clientType);

  const result = await authService.loginUser({
    email,
    password,
    clientType: resolvedClientType,
    meta: getRequestMeta(req),
  });

  const data = formatAuthPayload(res, result);
  return new ApiResponse(200, data, "Login successful").send(res);
}

async function refresh(req, res) {
  const body = req.validated?.body || {};
  const cookieRefreshToken = req.cookies?.[REFRESH_COOKIE_NAME];

  const authSource = cookieRefreshToken ? "cookie" : "body";
  const rawRefreshToken = cookieRefreshToken || body.refreshToken;
  const requestedClientType = body.clientType
    ? body.clientType
    : req.get("X-Client-Type")
    ? resolveClientType(req)
    : undefined;

  const result = await authService.refreshSession({
    rawRefreshToken,
    authSource,
    requestedClientType,
    csrfToken: req.get("X-CSRF-Token"),
    meta: getRequestMeta(req),
  });

  const data = formatAuthPayload(res, result);
  return new ApiResponse(200, data, "Session refreshed successfully").send(res);
}

async function logout(req, res) {
  const body = req.validated?.body || {};
  const cookieRefreshToken = req.cookies?.[REFRESH_COOKIE_NAME];
  const authSource = cookieRefreshToken ? "cookie" : req.authMethod || "body";
  const rawRefreshToken = cookieRefreshToken || body.refreshToken;

  await authService.logoutSession({
    rawRefreshToken,
    sessionId: req.sessionId,
    authSource,
    csrfToken: req.get("X-CSRF-Token"),
  });

  clearAuthCookies(res);
  return new ApiResponse(200, { loggedOut: true }, "Logged out successfully").send(
    res
  );
}

async function logoutAll(req, res) {
  await authService.logoutAllSessions({ userId: req.user.id });
  clearAuthCookies(res);

  return new ApiResponse(
    200,
    { loggedOutAll: true },
    "All active sessions have been revoked"
  ).send(res);
}

async function forgotPassword(req, res) {
  const { email } = req.validated.body;
  const result = await authService.requestPasswordReset({
    email,
    ipAddress: req.ip || req.socket?.remoteAddress || null,
  });

  return new ApiResponse(
    200,
    result,
    "If an account matching that email exists, a password reset request has been processed."
  ).send(res);
}

async function resetPassword(req, res) {
  const { token, newPassword } = req.validated.body;
  await authService.resetPassword({ token, newPassword });
  clearAuthCookies(res);

  return new ApiResponse(
    200,
    { reset: true },
    "Password has been reset successfully. Please log in with your new password."
  ).send(res);
}

async function changePassword(req, res) {
  const { currentPassword, newPassword } = req.validated.body;
  await authService.changePassword({
    userId: req.user.id,
    currentPassword,
    newPassword,
  });

  clearAuthCookies(res);

  return new ApiResponse(
    200,
    { changed: true },
    "Password changed successfully. All sessions have been revoked; please log in again."
  ).send(res);
}

async function getMe(req, res) {
  const user = await authService.getCurrentUser({ userId: req.user.id });
  return new ApiResponse(200, { user }, "Current user profile fetched").send(
    res
  );
}

module.exports = {
  register,
  login,
  refresh,
  logout,
  logoutAll,
  forgotPassword,
  resetPassword,
  changePassword,
  getMe,
};
