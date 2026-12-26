const rateLimit = require("express-rate-limit");

function createRateLimitHandler(message) {
  return (req, res) => {
    res.status(429).json({
      success: false,
      message,
      errors: [],
    });
  };
}

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  handler: createRateLimitHandler(
    "Too many authentication requests. Please try again later."
  ),
});

const strictAuthLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  handler: createRateLimitHandler(
    "Too many attempts on this endpoint. Please wait before trying again."
  ),
});

module.exports = {
  authLimiter,
  strictAuthLimiter,
};
