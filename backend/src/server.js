const { validateEnv } = require("./config/env");
const { connectDB, disconnectDB, sanitizeDatabaseMessage } = require("./config/db");
const app = require("./app");

let server = null;
let isShuttingDown = false;

async function shutdown(signal, exitCode = 0) {
  if (isShuttingDown) {
    return;
  }
  isShuttingDown = true;

  console.log(`\nReceived ${signal}. Starting graceful shutdown...`);

  const forceExitTimer = setTimeout(() => {
    console.error("Graceful shutdown timed out. Forcing exit.");
    process.exit(1);
  }, 10000);
  forceExitTimer.unref();

  try {
    if (server) {
      await new Promise((resolve, reject) => {
        server.close((err) => {
          if (err) return reject(err);
          console.log("HTTP server closed to new connections");
          return resolve();
        });
      });
    }

    await disconnectDB();
    console.log("MongoDB connection closed cleanly");
    clearTimeout(forceExitTimer);
    process.exit(exitCode);
  } catch (err) {
    console.error(
      "Error during graceful shutdown:",
      sanitizeDatabaseMessage(err.message)
    );
    clearTimeout(forceExitTimer);
    process.exit(1);
  }
}

async function startServer() {
  try {
    const env = validateEnv();
    await connectDB(env.MONGODB_URI);

    server = app.listen(env.PORT, () => {
      console.log(
        `AL-NAWAB backend running in ${env.NODE_ENV} mode on port ${env.PORT}`
      );
    });

    process.on("SIGINT", () => shutdown("SIGINT", 0));
    process.on("SIGTERM", () => shutdown("SIGTERM", 0));

    process.on("unhandledRejection", (reason) => {
      const msg =
        reason instanceof Error ? reason.message : String(reason);
      console.error("Unhandled Rejection:", sanitizeDatabaseMessage(msg));
      shutdown("unhandledRejection", 1);
    });

    process.on("uncaughtException", (err) => {
      console.error("Uncaught Exception:", sanitizeDatabaseMessage(err.message));
      shutdown("uncaughtException", 1);
    });
  } catch (err) {
    console.error(
      "Backend startup aborted:",
      sanitizeDatabaseMessage(err.message)
    );
    process.exit(1);
  }
}

if (require.main === module) {
  startServer();
}

module.exports = { startServer, shutdown };
