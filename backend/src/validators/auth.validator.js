const { z } = require("zod");
const { CLIENT_TYPES } = require("../models/Session");
const { isValidPhone } = require("../utils/normalize");

const clientTypeSchema = z
  .enum([CLIENT_TYPES.WEB, CLIENT_TYPES.MOBILE], {
    error: "clientType must be either 'web' or 'mobile'",
  })
  .optional();

const passwordStrengthSchema = z
  .string({ error: "Password is required" })
  .min(8, "Password must be at least 8 characters")
  .max(128, "Password cannot exceed 128 characters")
  .refine((val) => /[A-Z]/.test(val), {
    message: "Password must include at least one uppercase letter",
  })
  .refine((val) => /[a-z]/.test(val), {
    message: "Password must include at least one lowercase letter",
  })
  .refine((val) => /\d/.test(val), {
    message: "Password must include at least one digit",
  });

const registerSchema = {
  body: z.object({
    fullName: z
      .string({ error: "Full name is required" })
      .trim()
      .min(2, "Full name must be at least 2 characters")
      .max(100, "Full name cannot exceed 100 characters"),
    email: z
      .string({ error: "Email is required" })
      .trim()
      .email("Please provide a valid email address"),
    phone: z
      .string({ error: "Phone number is required" })
      .trim()
      .refine((val) => isValidPhone(val), {
        message: "Please provide a valid Indian or international phone number",
      }),
    password: passwordStrengthSchema,
    clientType: clientTypeSchema,
  }),
};

const loginSchema = {
  body: z.object({
    email: z
      .string({ error: "Email is required" })
      .trim()
      .email("Please provide a valid email address"),
    password: z
      .string({ error: "Password is required" })
      .min(1, "Password is required"),
    clientType: clientTypeSchema,
  }),
};

const refreshSchema = {
  body: z
    .object({
      refreshToken: z.string().trim().min(1).optional(),
      clientType: clientTypeSchema,
    })
    .optional()
    .default({}),
};

const logoutSchema = {
  body: z
    .object({
      refreshToken: z.string().trim().min(1).optional(),
    })
    .optional()
    .default({}),
};

const forgotPasswordSchema = {
  body: z.object({
    email: z
      .string({ error: "Email is required" })
      .trim()
      .email("Please provide a valid email address"),
  }),
};

const resetPasswordSchema = {
  body: z.object({
    token: z
      .string({ error: "Reset token is required" })
      .trim()
      .min(16, "Invalid reset token format"),
    newPassword: passwordStrengthSchema,
  }),
};

const changePasswordSchema = {
  body: z.object({
    currentPassword: z
      .string({ error: "Current password is required" })
      .min(1, "Current password is required"),
    newPassword: passwordStrengthSchema,
  }),
};

module.exports = {
  registerSchema,
  loginSchema,
  refreshSchema,
  logoutSchema,
  forgotPasswordSchema,
  resetPasswordSchema,
  changePasswordSchema,
};
