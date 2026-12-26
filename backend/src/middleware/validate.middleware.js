const ApiError = require("../utils/ApiError");

/**
 * Formats Zod v4 validation issues into structured field-level entries.
 * @param {import("zod").ZodIssue[]} issues
 * @param {"body" | "params" | "query"} location
 */
function formatZodIssues(issues, location) {
  return issues.map((issue) => ({
    location,
    field: issue.path.length > 0 ? issue.path.join(".") : location,
    message: issue.message,
    code: issue.code,
  }));
}

/**
 * Express middleware that validates req.body, req.params, and/or req.query
 * against provided Zod schemas before reaching route controllers.
 * @param {{ body?: import("zod").ZodTypeAny, params?: import("zod").ZodTypeAny, query?: import("zod").ZodTypeAny }} schemas
 */
function validate(schemas = {}) {
  return (req, res, next) => {
    const errors = [];
    const validated = { ...(req.validated || {}) };

    if (schemas.params) {
      const result = schemas.params.safeParse(req.params);
      if (!result.success) {
        errors.push(...formatZodIssues(result.error.issues, "params"));
      } else {
        validated.params = result.data;
        req.params = result.data;
      }
    }

    if (schemas.query) {
      const result = schemas.query.safeParse(req.query);
      if (!result.success) {
        errors.push(...formatZodIssues(result.error.issues, "query"));
      } else {
        // Express 5 defines req.query as a read-only getter; expose parsed query safely
        validated.query = result.data;
      }
    }

    if (schemas.body) {
      const result = schemas.body.safeParse(req.body ?? {});
      if (!result.success) {
        errors.push(...formatZodIssues(result.error.issues, "body"));
      } else {
        validated.body = result.data;
        req.body = result.data;
      }
    }

    if (errors.length > 0) {
      return next(new ApiError(400, "Validation failed", errors));
    }

    req.validated = validated;
    return next();
  };
}

module.exports = { validate, formatZodIssues };
