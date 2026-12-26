const mongoose = require("mongoose");

const CLIENT_TYPES = Object.freeze({
  WEB: "web",
  MOBILE: "mobile",
});

const sessionSchema = new mongoose.Schema(
  {
    user: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    clientType: {
      type: String,
      enum: Object.values(CLIENT_TYPES),
      required: true,
    },
    refreshTokenHash: {
      type: String,
      required: true,
      select: false,
    },
    previousRefreshTokenHash: {
      type: String,
      default: null,
      select: false,
    },
    previousTokenGraceUntil: {
      type: Date,
      default: null,
    },
    refreshTokenVersion: {
      type: Number,
      required: true,
      default: 0,
    },
    csrfTokenHash: {
      type: String,
      default: null,
      select: false,
    },
    userAgent: {
      type: String,
      trim: true,
      maxlength: 300,
      default: null,
    },
    ipAddress: {
      type: String,
      trim: true,
      maxlength: 64,
      default: null,
    },
    expiresAt: {
      type: Date,
      required: true,
    },
    revokedAt: {
      type: Date,
      default: null,
    },
    revokedReason: {
      type: String,
      default: null,
    },
    lastUsedAt: {
      type: Date,
      default: Date.now,
    },
  },
  {
    timestamps: true,
  }
);

sessionSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });
sessionSchema.index({ user: 1, revokedAt: 1 });

sessionSchema.methods.isActive = function () {
  return !this.revokedAt && this.expiresAt > new Date();
};

const Session =
  mongoose.models.Session || mongoose.model("Session", sessionSchema);

module.exports = {
  Session,
  CLIENT_TYPES,
};
