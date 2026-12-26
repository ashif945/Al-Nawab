const readline = require("readline");
const { z } = require("zod");
const { validateEnv } = require("../config/env");
const { connectDB, disconnectDB, sanitizeDatabaseMessage } = require("../config/db");
const User = require("../models/User");
const { ROLES } = require("../constants/roles");
const { isValidPhone, normalizeEmail, normalizePhone } = require("../utils/normalize");

const superAdminInputSchema = z.object({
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
  password: z
    .string({ error: "Password is required" })
    .min(12, "Administrator password must be at least 12 characters")
    .max(128, "Password cannot exceed 128 characters")
    .refine((val) => /[A-Z]/.test(val), {
      message: "Password must include at least one uppercase letter",
    })
    .refine((val) => /[a-z]/.test(val), {
      message: "Password must include at least one lowercase letter",
    })
    .refine((val) => /\d/.test(val), {
      message: "Password must include at least one digit",
    })
    .refine((val) => /[^A-Za-z0-9]/.test(val), {
      message: "Password must include at least one special character",
    }),
});

function promptQuestion(rl, question, hidden = false) {
  return new Promise((resolve) => {
    if (!hidden) {
      rl.question(question, (answer) => resolve(answer));
      return;
    }

    const onData = (char) => {
      const str = char.toString();
      if (str === "\n" || str === "\r" || str === "\u0004") {
        process.stdout.write("\n");
        process.stdin.removeListener("data", onData);
      } else {
        process.stdout.write("*");
      }
    };

    process.stdin.on("data", onData);
    rl.question(question, (answer) => {
      process.stdin.removeListener("data", onData);
      resolve(answer);
    });
  });
}

async function readAdminInputFromEnvOrPrompt() {
  const fromEnv = {
    fullName: process.env.ADMIN_FULL_NAME,
    email: process.env.ADMIN_EMAIL,
    phone: process.env.ADMIN_PHONE,
    password: process.env.ADMIN_PASSWORD,
  };

  if (
    fromEnv.fullName &&
    fromEnv.email &&
    fromEnv.phone &&
    fromEnv.password
  ) {
    return fromEnv;
  }

  if (!process.stdin.isTTY) {
    throw new Error(
      "Missing required environment variables: ADMIN_FULL_NAME, ADMIN_EMAIL, ADMIN_PHONE, ADMIN_PASSWORD"
    );
  }

  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
  });

  try {
    const fullName =
      fromEnv.fullName || (await promptQuestion(rl, "Admin Full Name: "));
    const email =
      fromEnv.email || (await promptQuestion(rl, "Admin Email: "));
    const phone =
      fromEnv.phone || (await promptQuestion(rl, "Admin Phone (+91...): "));
    const password =
      fromEnv.password ||
      (await promptQuestion(rl, "Admin Password (min 12 chars): ", true));

    return { fullName, email, phone, password };
  } finally {
    rl.close();
  }
}

/**
 * Provision the initial SUPER_ADMIN only if no SUPER_ADMIN exists yet.
 * Never logs passwords, raw credentials, or database connection secrets.
 */
async function provisionSuperAdmin(rawInput) {
  const parsed = superAdminInputSchema.safeParse(rawInput);
  if (!parsed.success) {
    const issues = parsed.error.issues
      .map((i) => `${i.path.join(".") || "input"}: ${i.message}`)
      .join("; ");
    throw new Error(`Invalid SUPER_ADMIN provisioning input (${issues})`);
  }

  const existingSuperAdmin = await User.exists({ role: ROLES.SUPER_ADMIN });
  if (existingSuperAdmin) {
    throw new Error(
      "Provisioning aborted: an initial SUPER_ADMIN account already exists."
    );
  }

  const email = normalizeEmail(parsed.data.email);
  const phone = normalizePhone(parsed.data.phone);

  const [emailConflict, phoneConflict] = await Promise.all([
    User.exists({ email }),
    User.exists({ phone }),
  ]);

  if (emailConflict) {
    throw new Error("Provisioning aborted: email is already registered.");
  }
  if (phoneConflict) {
    throw new Error("Provisioning aborted: phone number is already registered.");
  }

  const adminUser = await User.create({
    fullName: parsed.data.fullName,
    email,
    phone,
    password: parsed.data.password,
    role: ROLES.SUPER_ADMIN,
    isActive: true,
  });

  return {
    event: "INITIAL_SUPER_ADMIN_PROVISIONED",
    userId: adminUser._id.toString(),
    role: adminUser.role,
    timestamp: new Date().toISOString(),
  };
}

async function runCli() {
  try {
    const env = validateEnv();
    const rawInput = await readAdminInputFromEnvOrPrompt();
    await connectDB(env.MONGODB_URI);

    const auditRecord = await provisionSuperAdmin(rawInput);
    console.log(JSON.stringify(auditRecord));
    await disconnectDB();
    process.exit(0);
  } catch (err) {
    console.error(
      "SUPER_ADMIN provisioning failed:",
      sanitizeDatabaseMessage(err.message)
    );
    await disconnectDB().catch(() => {});
    process.exit(1);
  }
}

if (require.main === module) {
  runCli();
}

module.exports = {
  superAdminInputSchema,
  provisionSuperAdmin,
};
