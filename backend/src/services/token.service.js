const jwt = require("jsonwebtoken");
const ApiError = require("../utils/ApiError");
const { getRuntimeConfig } = require("../config/env");
const { generateRandomToken } = require("../utils/crypto");

function assertJwtSecrets() {
  const config = getRuntimeConfig();
  if (!config.jwt.accessSecret || !config.jwt.refreshSecret) {
    throw new ApiError(500, "JWT configuration is incomplete on server");
  }
  return config.jwt;
}

function signAccessToken({ userId, role, sessionId, refreshTokenVersion }) {
  const jwtConfig = assertJwtSecrets();

  return jwt.sign(
    {
      role,
      sid: sessionId,
      tv: refreshTokenVersion,
      type: "access",
    },
    jwtConfig.accessSecret,
    {
      subject: String(userId),
      expiresIn: jwtConfig.accessExpiresIn,
      issuer: jwtConfig.issuer,
      audience: jwtConfig.audience,
    }
  );
}

function signRefreshToken({ userId, sessionId, refreshTokenVersion }) {
  const jwtConfig = assertJwtSecrets();

  return jwt.sign(
    {
      sid: sessionId,
      tv: refreshTokenVersion,
      jti: generateRandomToken(16),
      type: "refresh",
    },
    jwtConfig.refreshSecret,
    {
      subject: String(userId),
      expiresIn: jwtConfig.refreshExpiresIn,
      issuer: jwtConfig.issuer,
      audience: jwtConfig.audience,
    }
  );
}

function verifyAccessToken(token) {
  const jwtConfig = assertJwtSecrets();

  const decoded = jwt.verify(token, jwtConfig.accessSecret, {
    issuer: jwtConfig.issuer,
    audience: jwtConfig.audience,
  });

  if (
    !decoded ||
    typeof decoded !== "object" ||
    decoded.type !== "access" ||
    !decoded.sub ||
    !decoded.sid
  ) {
    throw new ApiError(401, "Invalid access token");
  }

  return decoded;
}

function verifyRefreshToken(token) {
  const jwtConfig = assertJwtSecrets();

  const decoded = jwt.verify(token, jwtConfig.refreshSecret, {
    issuer: jwtConfig.issuer,
    audience: jwtConfig.audience,
  });

  if (
    !decoded ||
    typeof decoded !== "object" ||
    decoded.type !== "refresh" ||
    !decoded.sub ||
    !decoded.sid
  ) {
    throw new ApiError(401, "Invalid refresh token");
  }

  return decoded;
}

module.exports = {
  signAccessToken,
  signRefreshToken,
  verifyAccessToken,
  verifyRefreshToken,
};
