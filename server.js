
require("dotenv").config();

var express = require("express");
var cors = require("cors");

var UserRouter = require("./user/user.js");
var AdminRouter = require("./admin/admin.js");
var ExhibitorRouter = require("./Exhibitor/Exhibitor.js");
var ChatbotRouter = require("./router/chatbot");

var {
  verifyToken,
  isAdmin,
  isExhibitor,
  allowRoles
} = require("./middleware/auth");

const { ConnectToDb } = require("./mongo");

var server = express();

// Middleware
server.use(express.json());
server.use(cors());

// Uploaded files
server.use("/uploads", express.static("uploads"));

// Test route
server.get("/", (req, res) => {
  res.json({ message: "Server is running" });
});

// User Routes
server.use("/user", UserRouter);

// Admin Routes
server.use("/admin", verifyToken, isAdmin, AdminRouter);

// Exhibitor Routes
server.use("/exhibitor", verifyToken, isExhibitor, ExhibitorRouter);

// Chatbot Routes
server.use(
  "/chatbot",
  verifyToken,
  allowRoles("admin", "exhibitor", "attendee"),
  ChatbotRouter
);

// Unknown Route
server.use((req, res) => {
  res.status(404).json({
    message: "Route not found: " + req.method + " " + req.originalUrl
  });
});

// Error Handler
server.use((err, req, res, next) => {
  console.log("Server error:", err.stack);

  res.status(500).json({
    message: "Something went wrong",
    reason: err.message
  });
});

// Server Port
var PORT = process.env.PORT || 5000;

// Database Connection
ConnectToDb()
  .then(() => {
    server.listen(PORT, () => {
      console.log("Server is running on port: " + PORT);
    });
  })
  .catch((error) => {
    console.log("Database connection failed:", error);
  });
