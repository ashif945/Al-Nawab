const express = require("express");
const healthRoutes = require("./health.routes");
const authRoutes = require("./auth.routes");

const router = express.Router();

router.use("/health", healthRoutes);
router.use("/auth", authRoutes);

// Future phase route mounts:
// router.use("/menu", menuRoutes);
// router.use("/reservations", reservationRoutes);
// router.use("/orders", orderRoutes);

module.exports = router;
