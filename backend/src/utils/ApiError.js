class ApiError extends Error {
  /**
   * @param {number} statusCode
   * @param {string} message
   * @param {Array<Record<string, unknown>>} [errors]
   */
  constructor(statusCode, message, errors = []) {
    super(message);
    this.name = "ApiError";
    this.statusCode = statusCode;
    this.errors = Array.isArray(errors) ? errors : [errors];
    this.isOperational = true;

    Error.captureStackTrace(this, this.constructor);
  }
}

module.exports = ApiError;
