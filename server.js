require("dotenv").config();
var express = require("express");
var cors = require("cors");
var adminapi = require("./Admin/admin.js");
var userapi = require("./user/user.js");
var exhibitorapi = require("./Exhibitor/Exhibitor.js");
var ChatbotRouter = require("./router/chatbot");
var verifyToken = require("./middleware/auth");
var { isAdmin, isExhibitor, allowRoles } = require("./middleware/auth");

var server = express();

server.use(express.json());
server.use(cors());

// makes uploaded logos and documents available in the browser
server.use("/uploads", express.static("uploads"));

// test route to check the server is running
server.get("/", (req, res) => {
  res.json({ "message": "Server is running" });
});

// Routes

// user.js has public routes (register, login, confirm), so the role checks go inside that file
server.use("/user", userapi);

// only a logged in admin can use every route in admin.js
server.use("/admin", verifyToken, isAdmin, adminapi);

// only a logged in exhibitor can use every route in Exhibitor.js
server.use("/exhibitor", verifyToken, isExhibitor, exhibitorapi);

// any logged in user (admin, exhibitor or attendee) can use the chatbot
server.use("/chatbot", verifyToken, allowRoles("admin", "exhibitor", "attendee"), ChatbotRouter);

// unknown address
server.use((req, res) => {
  res.json({ "message": "Route not found: " + req.method + " " + req.originalUrl });
});

// any error thrown inside a route ends here, so the request never hangs
server.use((err, req, res, next) => {
  console.log("Server error:", err.stack);
  res.json({ "message": "Something went wrong", "reason": err.message });
});

var PORT = process.env.PORT || 5000;

server.listen(PORT, () => {
  console.log("Server is running on port: " + PORT);
});