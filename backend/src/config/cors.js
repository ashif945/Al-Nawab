const ApiError = require("../utils/ApiError");
const { getRuntimeConfig } = require("./env");

function createCorsOptions() {
  const { clientOrigins } = getRuntimeConfig();

  return {
    origin(origin, callback) {
      // Allow server-to-server / CLI / native mobile requests with no Origin header
      if (!origin) {
        return callback(null, true);
      }

      if (clientOrigins.includes(origin)) {
        return callback(null, true);
      }

      return callback(
        new ApiError(403, "CORS policy: Origin not allowed by server configuration")
      );
    },
    credentials: true,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: [
      "Content-Type",
      "Authorization",
      "X-CSRF-Token",
      "X-Client-Type",
    ],
    exposedHeaders: ["X-CSRF-Token"],
    optionsSuccessStatus: 204,
  };
}

module.exports = { createCorsOptions };
