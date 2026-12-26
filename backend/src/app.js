const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const cookieParser = require("cookie-parser");
const rateLimit = require("express-rate-limit");

const { createCorsOptions } = require("./config/cors");
const apiRoutes = require("./routes/index.routes");
const notFoundMiddleware = require("./middleware/notFound.middleware");
const errorMiddleware = require("./middleware/error.middleware");

const app = express();

// Security headers
app.use(helmet());

// Strict CORS configuration restricted to configured frontend origin(s)
app.use(cors(createCorsOptions()));

// Body and cookie parsers with safe payload limits
app.use(express.json({ limit: "100kb" }));
app.use(express.urlencoded({ extended: true, limit: "100kb" }));
app.use(cookieParser());

// API rate limiting
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 100,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  handler: (req, res) => {
    res.status(429).json({
      success: false,
      message: "Too many requests, please try again later.",
      errors: [],
    });
  },
});

app.use("/api", apiLimiter);

// API routes
app.use("/api", apiRoutes);

// Unknown route handling & centralized error handler
app.use(notFoundMiddleware);
app.use(errorMiddleware);

module.exports = app;
