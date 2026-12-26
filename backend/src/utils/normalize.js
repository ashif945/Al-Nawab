const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const E164_PHONE_REGEX = /^\+[1-9]\d{9,14}$/;
const INDIAN_LOCAL_10_REGEX = /^[6-9]\d{9}$/;

function normalizeEmail(email) {
  if (typeof email !== "string") return "";
  return email.trim().toLowerCase();
}

/**
 * Normalizes Indian local numbers (e.g. 9876543210, 09876543210, +91 98765 43210)
 * to E.164 (+919876543210) while preserving valid international E.164 numbers.
 */
function normalizePhone(phone) {
  if (typeof phone !== "string") return "";

  const stripped = phone.trim().replace(/[\s\-().]/g, "");

  if (INDIAN_LOCAL_10_REGEX.test(stripped)) {
    return `+91${stripped}`;
  }

  if (/^0[6-9]\d{9}$/.test(stripped)) {
    return `+91${stripped.slice(1)}`;
  }

  if (/^91[6-9]\d{9}$/.test(stripped)) {
    return `+${stripped}`;
  }

  if (stripped.startsWith("00") && /^\d{12,17}$/.test(stripped)) {
    return `+${stripped.slice(2)}`;
  }

  return stripped;
}

function isValidEmail(email) {
  return EMAIL_REGEX.test(normalizeEmail(email));
}

function isValidPhone(phone) {
  const normalized = normalizePhone(phone);
  return E164_PHONE_REGEX.test(normalized);
}

module.exports = {
  EMAIL_REGEX,
  E164_PHONE_REGEX,
  normalizeEmail,
  normalizePhone,
  isValidEmail,
  isValidPhone,
};
