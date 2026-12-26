const { z } = require("zod");

require("dotenv").config({ quiet: true });

const SUPPORTED_ENVS = ["development", "test", "production"];
const SUPPORTED_SAME_SITE = ["lax", "strict", "none"];

const DURATION_REGEX = /^(\d+)(s|m|h|d)$/i;

const urlSchema = z
  .string()
  .trim()
  .refine(
    (value) => {
      try {
        const parsed = new URL(value);
        return parsed.protocol === "http:" || parsed.protocol === "https:";
      } catch {
        return false;
      }
    },
    { message: "Must be a valid http:// or https:// URL" }
  );

const clientUrlsSchema = z
  .string()
  .trim()
  .min(1, "CLIENT_URL is required")
  .transform((value) =>
    value
      .split(",")
      .map((origin) => origin.trim())
      .filter(Boolean)
  )
  .refine((origins) => origins.length > 0, {
    message: "CLIENT_URL must contain at least one origin",
  })
  .refine(
    (origins) => origins.every((origin) => urlSchema.safeParse(origin).success),
    {
      message: "Each origin in CLIENT_URL must be a valid http(s) URL",
    }
  );

const optionalBooleanSchema = z
  .string()
  .trim()
  .optional()
  .transform((value) => {
    if (value === undefined || value === "") return undefined;
    if (value.toLowerCase() === "true") return true;
    if (value.toLowerCase() === "false") return false;
    return value;
  })
  .refine((val) => val === undefined || typeof val === "boolean", {
    message: "Must be 'true' or 'false'",
  });

const envSchema = z
  .object({
    NODE_ENV: z.enum(SUPPORTED_ENVS, {
      error: `NODE_ENV must be one of: ${SUPPORTED_ENVS.join(", ")}`,
    }),
    PORT: z.coerce
      .number({ error: "PORT must be a valid number" })
      .int("PORT must be an integer")
      .min(1, "PORT must be between 1 and 65535")
      .max(65535, "PORT must be between 1 and 65535"),
    CLIENT_URL: clientUrlsSchema,
    MONGODB_URI: z
      .string({ error: "MONGODB_URI is required" })
      .trim()
      .min(1, "MONGODB_URI is required")
      .refine(
        (uri) => uri.startsWith("mongodb://") || uri.startsWith("mongodb+srv://"),
        {
          message: "MONGODB_URI must start with mongodb:// or mongodb+srv://",
        }
      ),
    JWT_ACCESS_SECRET: z
      .string({ error: "JWT_ACCESS_SECRET is required" })
      .trim()
      .min(16, "JWT_ACCESS_SECRET must be at least 16 characters"),
    JWT_REFRESH_SECRET: z
      .string({ error: "JWT_REFRESH_SECRET is required" })
      .trim()
      .min(16, "JWT_REFRESH_SECRET must be at least 16 characters"),
    JWT_ACCESS_EXPIRES_IN: z
      .string()
      .trim()
      .default("15m")
      .refine((v) => DURATION_REGEX.test(v), {
        message: "JWT_ACCESS_EXPIRES_IN must match <number><s|m|h|d> (e.g. 15m)",
      }),
    JWT_REFRESH_EXPIRES_IN: z
      .string()
      .trim()
      .default("7d")
      .refine((v) => DURATION_REGEX.test(v), {
        message: "JWT_REFRESH_EXPIRES_IN must match <number><s|m|h|d> (e.g. 7d)",
      }),
    JWT_ISSUER: z.string().trim().min(1).default("al-nawab-api"),
    JWT_AUDIENCE: z.string().trim().min(1).default("al-nawab-clients"),
    BCRYPT_SALT_ROUNDS: z.coerce
      .number({ error: "BCRYPT_SALT_ROUNDS must be a number" })
      .int("BCRYPT_SALT_ROUNDS must be an integer")
      .min(10, "BCRYPT_SALT_ROUNDS must be between 10 and 14")
      .max(14, "BCRYPT_SALT_ROUNDS must be between 10 and 14")
      .default(12),
    COOKIE_DOMAIN: z
      .string()
      .trim()
      .optional()
      .transform((value) => (value ? value : undefined)),
    COOKIE_SECURE: optionalBooleanSchema,
    COOKIE_SAME_SITE: z
      .string()
      .trim()
      .toLowerCase()
      .optional()
      .transform((value) => (value ? value : "lax"))
      .refine((value) => SUPPORTED_SAME_SITE.includes(value), {
        message: `COOKIE_SAME_SITE must be one of: ${SUPPORTED_SAME_SITE.join(", ")}`,
      }),
  })
  .superRefine((data, ctx) => {
    if (data.JWT_ACCESS_SECRET === data.JWT_REFRESH_SECRET) {
      ctx.addIssue({
        code: "custom",
        path: ["JWT_REFRESH_SECRET"],
        message: "JWT_REFRESH_SECRET must be different from JWT_ACCESS_SECRET",
      });
    }

    if (data.NODE_ENV === "production") {
      if (data.JWT_ACCESS_SECRET.length < 32) {
        ctx.addIssue({
          code: "custom",
          path: ["JWT_ACCESS_SECRET"],
          message: "JWT_ACCESS_SECRET must be at least 32 characters in production",
        });
      }
      if (data.JWT_REFRESH_SECRET.length < 32) {
        ctx.addIssue({
          code: "custom",
          path: ["JWT_REFRESH_SECRET"],
          message: "JWT_REFRESH_SECRET must be at least 32 characters in production",
        });
      }
    }

    const effectiveCookieSecure =
      data.COOKIE_SECURE !== undefined
        ? data.COOKIE_SECURE
        : data.NODE_ENV === "production";

    if (data.COOKIE_SAME_SITE === "none" && !effectiveCookieSecure) {
      ctx.addIssue({
        code: "custom",
        path: ["COOKIE_SECURE"],
        message: "COOKIE_SECURE must be true when COOKIE_SAME_SITE is 'none'",
      });
    }
  });

/**
 * Validates required environment variables at startup without leaking values.
 * @param {NodeJS.ProcessEnv} rawEnv
 */
function validateEnv(rawEnv = process.env) {
  const result = envSchema.safeParse(rawEnv);

  if (!result.success) {
    const details = result.error.issues
      .map((issue) => {
        const key = issue.path.join(".") || "ENV";
        return `  - ${key}: ${issue.message}`;
      })
      .join("\n");

    throw new Error(`Environment configuration error:\n${details}`);
  }

  return result.data;
}

function parseDurationToMs(durationStr, fallbackMs) {
  const match = DURATION_REGEX.exec(String(durationStr || "").trim());
  if (!match) return fallbackMs;

  const value = Number(match[1]);
  const unit = match[2].toLowerCase();
  const multipliers = {
    s: 1000,
    m: 60 * 1000,
    h: 60 * 60 * 1000,
    d: 24 * 60 * 60 * 1000,
  };

  return value * multipliers[unit];
}

function getRuntimeConfig() {
  const nodeEnv = SUPPORTED_ENVS.includes(process.env.NODE_ENV)
    ? process.env.NODE_ENV
    : "development";

  const parsedPort = Number(process.env.PORT);
  const port =
    Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535
      ? parsedPort
      : 5000;

  const rawClientUrl = process.env.CLIENT_URL || "http://localhost:3000";
  const clientOrigins = rawClientUrl
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean);

  const parsedSaltRounds = Number(process.env.BCRYPT_SALT_ROUNDS);
  const bcryptSaltRounds =
    Number.isInteger(parsedSaltRounds) &&
    parsedSaltRounds >= 10 &&
    parsedSaltRounds <= 14
      ? parsedSaltRounds
      : 12;

  const cookieSecure =
    process.env.COOKIE_SECURE === "true"
      ? true
      : process.env.COOKIE_SECURE === "false"
      ? false
      : nodeEnv === "production";

  const rawSameSite = (process.env.COOKIE_SAME_SITE || "lax").toLowerCase();
  const cookieSameSite = SUPPORTED_SAME_SITE.includes(rawSameSite)
    ? rawSameSite
    : "lax";

  const jwtAccessExpiresIn = process.env.JWT_ACCESS_EXPIRES_IN || "15m";
  const jwtRefreshExpiresIn = process.env.JWT_REFRESH_EXPIRES_IN || "7d";

  return {
    nodeEnv,
    isProduction: nodeEnv === "production",
    port,
    clientOrigins,
    jwt: {
      accessSecret: process.env.JWT_ACCESS_SECRET || "",
      refreshSecret: process.env.JWT_REFRESH_SECRET || "",
      accessExpiresIn: jwtAccessExpiresIn,
      refreshExpiresIn: jwtRefreshExpiresIn,
      accessExpiresMs: parseDurationToMs(jwtAccessExpiresIn, 15 * 60 * 1000),
      refreshExpiresMs: parseDurationToMs(
        jwtRefreshExpiresIn,
        7 * 24 * 60 * 60 * 1000
      ),
      issuer: process.env.JWT_ISSUER || "al-nawab-api",
      audience: process.env.JWT_AUDIENCE || "al-nawab-clients",
    },
    bcryptSaltRounds,
    cookie: {
      domain: process.env.COOKIE_DOMAIN?.trim() || undefined,
      secure: cookieSecure,
      sameSite: cookieSameSite,
    },
  };
}

module.exports = {
  SUPPORTED_ENVS,
  SUPPORTED_SAME_SITE,
  validateEnv,
  getRuntimeConfig,
  parseDurationToMs,
};
