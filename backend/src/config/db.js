const mongoose = require("mongoose");

const READY_STATE_LABELS = {
  0: "disconnected",
  1: "connected",
  2: "connecting",
  3: "disconnecting",
};

let listenersRegistered = false;
let pendingConnectionPromise = null;

/**
 * Removes any embedded credentials if a URI appears inside an error message.
 */
function sanitizeDatabaseMessage(message) {
  if (typeof message !== "string") return "Unknown database error";
  return message.replace(
    /mongodb(\+srv)?:\/\/[^@\s]+@/gi,
    "mongodb$1://<credentials>@"
  );
}

function registerConnectionListeners() {
  if (listenersRegistered) return;
  listenersRegistered = true;

  mongoose.connection.on("connected", () => {
    console.log("MongoDB connection established");
  });

  mongoose.connection.on("reconnected", () => {
    console.log("MongoDB connection re-established");
  });

  mongoose.connection.on("disconnected", () => {
    console.warn("MongoDB disconnected");
  });

  mongoose.connection.on("error", (err) => {
    console.error("MongoDB connection error:", sanitizeDatabaseMessage(err.message));
  });
}

/**
 * Connects to MongoDB via Mongoose and prevents duplicate parallel connections.
 * @param {string} uri
 */
async function connectDB(uri = process.env.MONGODB_URI) {
  if (!uri || typeof uri !== "string" || !uri.trim()) {
    throw new Error("MONGODB_URI is required to establish a database connection");
  }

  // Reuse existing active connection
  if (mongoose.connection.readyState === 1) {
    return mongoose.connection;
  }

  // Await in-flight connection attempt if already connecting
  if (pendingConnectionPromise) {
    return pendingConnectionPromise;
  }

  registerConnectionListeners();

  pendingConnectionPromise = mongoose
    .connect(uri.trim(), {
      serverSelectionTimeoutMS: 5000,
      socketTimeoutMS: 45000,
      maxPoolSize: 10,
    })
    .then(() => mongoose.connection)
    .catch((err) => {
      throw new Error(
        `Failed to connect to MongoDB: ${sanitizeDatabaseMessage(err.message)}`
      );
    })
    .finally(() => {
      pendingConnectionPromise = null;
    });

  return pendingConnectionPromise;
}

/**
 * Gracefully closes the active Mongoose connection if open or connecting.
 */
async function disconnectDB() {
  if (mongoose.connection.readyState === 0) {
    return;
  }

  await mongoose.connection.close();
}

function getDbStatus() {
  const readyState = mongoose.connection.readyState;
  return {
    connected: readyState === 1,
    status: READY_STATE_LABELS[readyState] || "unknown",
  };
}

module.exports = {
  connectDB,
  disconnectDB,
  getDbStatus,
  sanitizeDatabaseMessage,
};
