const express = require("express");
const authController = require("../controllers/auth.controller");
const { validate } = require("../middleware/validate.middleware");
const {
  authenticate,
  optionalAuthenticate,
  requireCsrf,
} = require("../middleware/auth.middleware");
const {
  authLimiter,
  strictAuthLimiter,
} = require("../middleware/rateLimit.middleware");
const {
  registerSchema,
  loginSchema,
  refreshSchema,
  logoutSchema,
  forgotPasswordSchema,
  resetPasswordSchema,
  changePasswordSchema,
} = require("../validators/auth.validator");

const router = express.Router();

router.use(authLimiter);

router.post(
  "/register",
  validate(registerSchema),
  authController.register
);

router.post(
  "/login",
  strictAuthLimiter,
  validate(loginSchema),
  authController.login
);

router.post(
  "/refresh",
  validate(refreshSchema),
  authController.refresh
);

router.post(
  "/logout",
  optionalAuthenticate,
  requireCsrf,
  validate(logoutSchema),
  authController.logout
);

router.post(
  "/logout-all",
  authenticate,
  requireCsrf,
  authController.logoutAll
);

router.post(
  "/forgot-password",
  strictAuthLimiter,
  validate(forgotPasswordSchema),
  authController.forgotPassword
);

router.post(
  "/reset-password",
  strictAuthLimiter,
  validate(resetPasswordSchema),
  authController.resetPassword
);

router.post(
  "/change-password",
  authenticate,
  requireCsrf,
  validate(changePasswordSchema),
  authController.changePassword
);

router.get("/me", authenticate, authController.getMe);

module.exports = router;
