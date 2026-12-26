const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const { ALL_ROLES, ROLES } = require("../constants/roles");
const { getRuntimeConfig } = require("../config/env");
const {
  EMAIL_REGEX,
  E164_PHONE_REGEX,
  normalizeEmail,
  normalizePhone,
} = require("../utils/normalize");

const userSchema = new mongoose.Schema(
  {
    fullName: {
      type: String,
      required: [true, "Full name is required"],
      trim: true,
      minlength: [2, "Full name must be at least 2 characters"],
      maxlength: [100, "Full name cannot exceed 100 characters"],
    },
    email: {
      type: String,
      required: [true, "Email is required"],
      unique: true,
      trim: true,
      lowercase: true,
      set: normalizeEmail,
      match: [EMAIL_REGEX, "Please provide a valid email address"],
    },
    phone: {
      type: String,
      required: [true, "Phone number is required"],
      unique: true,
      sparse: true,
      trim: true,
      set: (value) => (value ? normalizePhone(value) : undefined),
      match: [
        E164_PHONE_REGEX,
        "Please provide a valid Indian or international phone number",
      ],
    },
    password: {
      type: String,
      required: [true, "Password is required"],
      minlength: [8, "Password must be at least 8 characters"],
      select: false,
    },
    role: {
      type: String,
      enum: {
        values: ALL_ROLES,
        message: "Invalid user role",
      },
      default: ROLES.CUSTOMER,
    },
    isActive: {
      type: Boolean,
      default: true,
      index: true,
    },
    isEmailVerified: {
      type: Boolean,
      default: false,
    },
    isPhoneVerified: {
      type: Boolean,
      default: false,
    },
    avatar: {
      type: String,
      trim: true,
      default: null,
    },
    passwordChangedAt: {
      type: Date,
      default: null,
      select: false,
    },
    lastLoginAt: {
      type: Date,
      default: null,
    },
    refreshTokenVersion: {
      type: Number,
      default: 0,
      select: false,
    },
    failedLoginAttempts: {
      type: Number,
      default: 0,
      select: false,
    },
    lockUntil: {
      type: Date,
      default: null,
      select: false,
    },
  },
  {
    timestamps: true,
    toJSON: {
      transform(doc, ret) {
        delete ret.password;
        delete ret.passwordChangedAt;
        delete ret.refreshTokenVersion;
        delete ret.failedLoginAttempts;
        delete ret.lockUntil;
        delete ret.__v;
        return ret;
      },
    },
  }
);

userSchema.index({ role: 1, isActive: 1 });

userSchema.pre("save", async function () {
  if (!this.isModified("password")) {
    return;
  }

  const { bcryptSaltRounds } = getRuntimeConfig();
  this.password = await bcrypt.hash(this.password, bcryptSaltRounds);

  if (!this.isNew) {
    // Subtract 1 second so tokens issued immediately after save remain valid if issued post-hash
    this.passwordChangedAt = new Date(Date.now() - 1000);
  }
});

userSchema.methods.comparePassword = async function (candidatePassword) {
  if (!this.password || typeof candidatePassword !== "string") {
    return false;
  }
  return bcrypt.compare(candidatePassword, this.password);
};

userSchema.methods.changedPasswordAfter = function (jwtIssuedAtSeconds) {
  if (!this.passwordChangedAt || !jwtIssuedAtSeconds) {
    return false;
  }
  const changedTimestampSeconds = Math.floor(
    this.passwordChangedAt.getTime() / 1000
  );
  return changedTimestampSeconds > jwtIssuedAtSeconds;
};

userSchema.methods.toSafeJSON = function () {
  return {
    id: this._id.toString(),
    fullName: this.fullName,
    email: this.email,
    phone: this.phone,
    role: this.role,
    isActive: this.isActive,
    isEmailVerified: this.isEmailVerified,
    isPhoneVerified: this.isPhoneVerified,
    avatar: this.avatar,
    lastLoginAt: this.lastLoginAt,
    createdAt: this.createdAt,
    updatedAt: this.updatedAt,
  };
};

const User = mongoose.models.User || mongoose.model("User", userSchema);

module.exports = User;
