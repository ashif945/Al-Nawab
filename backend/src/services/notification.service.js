/**
 * Notification service abstraction for future email/SMS providers.
 * Never logs secrets, reset tokens, or passwords, and never fabricates delivery.
 */

function isEmailProviderConfigured() {
  return false;
}

function isSmsProviderConfigured() {
  return false;
}

async function sendVerificationNotice({ userId, channel = "email" }) {
  const configured =
    channel === "sms"
      ? isSmsProviderConfigured()
      : isEmailProviderConfigured();

  return {
    delivered: false,
    configured,
    channel,
    userId: String(userId),
    message:
      "Verification delivery provider is not configured; verification pending provider setup.",
  };
}

async function sendPasswordResetNotice({ userId }) {
  const configured = isEmailProviderConfigured();

  // Future provider integration will dispatch the reset link here without logging tokens.
  return {
    delivered: false,
    configured,
    channel: "email",
    userId: String(userId),
    message:
      "Password reset delivery provider is not configured; token stored securely for future dispatch.",
  };
}

module.exports = {
  isEmailProviderConfigured,
  isSmsProviderConfigured,
  sendVerificationNotice,
  sendPasswordResetNotice,
};
