const { ZodError } = require("zod");
const ApiError = require("../utils/ApiError");
const { getRuntimeConfig } = require("../config/env");
const { sanitizeDatabaseMessage } = require("../config/db");

function normalizeError(err) {
  if (err instanceof ApiError) {
    return err;
  }

  if (err instanceof ZodError) {
    const errors = err.issues.map((issue) => ({
      field: issue.path.length > 0 ? issue.path.join(".") : "input",
      message: issue.message,
      code: issue.code,
    }));
    return new ApiError(400, "Validation failed", errors);
  }

  // Malformed JSON request payload from express.json()
  if (err instanceof SyntaxError && err.type === "entity.parse.failed") {
    return new ApiError(400, "Malformed JSON payload in request body", [
      { field: "body", message: "Request body contains invalid JSON" },
    ]);
  }

  // Payload exceeds configured size limit
  if (err.type === "entity.too.large" || err.status === 413) {
    return new ApiError(413, "Request payload exceeds the allowed size limit");
  }

  // Mongoose ValidationError
  if (err.name === "ValidationError" && err.errors) {
    const errors = Object.values(err.errors).map((item) => ({
      field: item.path || "field",
      message: item.message,
    }));
    return new ApiError(400, "Database validation failed", errors);
  }

  // Mongoose CastError (e.g., invalid ObjectId format)
  if (err.name === "CastError") {
    return new ApiError(400, `Invalid value for ${err.path || "identifier"}`, [
      {
        field: err.path || "id",
        message: "Provided identifier format is invalid",
      },
    ]);
  }

  // MongoDB duplicate-key error (E11000)
  if (err.code === 11000) {
    const fields = Object.keys(err.keyPattern || err.keyValue || {});
    const fieldName = fields[0] || "resource";
    return new ApiError(409, `${fieldName} already exists`, [
      { field: fieldName, message: `Duplicate value for ${fieldName}` },
    ]);
  }

  // MongoDB server selection / network connectivity errors
  if (
    err.name === "MongoNetworkError" ||
    err.name === "MongoServerSelectionError"
  ) {
    return new ApiError(503, "Database service is temporarily unavailable");
  }

  // JWT / authentication errors (ready for Phase 2)
  if (err.name === "JsonWebTokenError") {
    return new ApiError(401, "Invalid authentication token");
  }

  if (err.name === "TokenExpiredError") {
    return new ApiError(401, "Authentication token has expired");
  }

  const statusCode = err.statusCode || err.status || 500;
  const safeMessage =
    statusCode >= 500
      ? "Internal server error"
      : sanitizeDatabaseMessage(err.message || "Request failed");

  return new ApiError(statusCode, safeMessage);
}

const errorMiddleware = (err, req, res, next) => {
  if (res.headersSent) {
    return next(err);
  }

  const { isProduction } = getRuntimeConfig();
  const normalized = normalizeError(err);

  if (normalized.statusCode >= 500) {
    const safeLog = sanitizeDatabaseMessage(
      isProduction ? normalized.message : err.stack || err.message || normalized.message
    );
    console.error(`[Error ${normalized.statusCode}]`, safeLog);
  }

  const message =
    isProduction && normalized.statusCode >= 500
      ? "Internal server error"
      : normalized.message;

  const errors =
    isProduction && normalized.statusCode >= 500 ? [] : normalized.errors;

  return res.status(normalized.statusCode).json({
    success: false,
    message,
    errors,
  });
};

module.exports = errorMiddleware;
