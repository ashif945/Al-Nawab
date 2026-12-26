const { getRuntimeConfig } = require("../config/env");

const ACCESS_COOKIE_NAME = "al_nawab_access";
const REFRESH_COOKIE_NAME = "al_nawab_refresh";
const CSRF_COOKIE_NAME = "al_nawab_csrf";

function buildBaseCookieOptions() {
  const { cookie } = getRuntimeConfig();
  const options = {
    secure: cookie.secure,
    sameSite: cookie.sameSite,
  };

  if (cookie.domain) {
    options.domain = cookie.domain;
  }

  return options;
}

function setAuthCookies(res, { accessToken, refreshToken, csrfToken }) {
  const { jwt } = getRuntimeConfig();
  const base = buildBaseCookieOptions();

  res.cookie(ACCESS_COOKIE_NAME, accessToken, {
    ...base,
    httpOnly: true,
    path: "/api",
    maxAge: jwt.accessExpiresMs,
  });

  res.cookie(REFRESH_COOKIE_NAME, refreshToken, {
    ...base,
    httpOnly: true,
    path: "/api/auth",
    maxAge: jwt.refreshExpiresMs,
  });

  if (csrfToken) {
    res.cookie(CSRF_COOKIE_NAME, csrfToken, {
      ...base,
      httpOnly: false,
      path: "/",
      maxAge: jwt.refreshExpiresMs,
    });
  }
}

function clearAuthCookies(res) {
  const base = buildBaseCookieOptions();

  res.clearCookie(ACCESS_COOKIE_NAME, {
    ...base,
    httpOnly: true,
    path: "/api",
  });

  res.clearCookie(REFRESH_COOKIE_NAME, {
    ...base,
    httpOnly: true,
    path: "/api/auth",
  });

  res.clearCookie(CSRF_COOKIE_NAME, {
    ...base,
    httpOnly: false,
    path: "/",
  });
}

module.exports = {
  ACCESS_COOKIE_NAME,
  REFRESH_COOKIE_NAME,
  CSRF_COOKIE_NAME,
  setAuthCookies,
  clearAuthCookies,
};
