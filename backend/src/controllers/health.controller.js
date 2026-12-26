const ApiResponse = require("../utils/ApiResponse");
const { getDbStatus } = require("../config/db");
const { getRuntimeConfig } = require("../config/env");

const checkHealth = (req, res) => {
  const dbStatus = getDbStatus();
  const { nodeEnv } = getRuntimeConfig();
  const isReady = dbStatus.connected;
  const statusCode = isReady ? 200 : 503;

  const payload = {
    application: "AL-NAWAB Royal Mughlai Restaurant",
    status: isReady ? "Healthy" : "Degraded",
    environment: nodeEnv,
    timestamp: new Date().toISOString(),
    database: {
      connected: dbStatus.connected,
      status: dbStatus.status,
    },
  };

  const message = isReady
    ? "AL-NAWAB backend is running successfully"
    : "AL-NAWAB backend is running, but database is not ready";

  return new ApiResponse(statusCode, payload, message).send(res);
};

module.exports = { checkHealth };
