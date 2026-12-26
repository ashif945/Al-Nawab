const crypto = require("crypto");

function sha256(value) {
  return crypto.createHash("sha256").update(String(value)).digest("hex");
}

function generateRandomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString("hex");
}

function safeTimingEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }

  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);

  if (bufA.length !== bufB.length) {
    return false;
  }

  return crypto.timingSafeEqual(bufA, bufB);
}

module.exports = {
  sha256,
  generateRandomToken,
  safeTimingEqual,
};
