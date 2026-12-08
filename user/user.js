var express = require("express");
var router = express.Router();
var bcrypt = require("bcrypt");
var jwt = require("jsonwebtoken");
var { MongoClient } = require('mongodb');
var crypto = require("crypto");
var { sendResetLink } = require("../controller/sendemail");

// ---------- Database connection ----------
var mongoserver = new MongoClient(process.env.MONGO_URL);
var db = mongoserver.db('Mernproject');

// Read JSON sent by React
router.use(express.json());

// REGISTER
var NAME_REGEX = /^[A-Za-z]+(?: [A-Za-z]+)*$/;
var EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
var DEFAULT_ROLE = "attendee";
var DEFAULT_INCOME = 1000;      // starting balance for every new user
var DEFAULT_CURRENCY = "PKR";

router.post("/register", async (req, res) => {
  var { name, email, password } = req.body || {};

  if (!name || !email || !password) {
    res.json({ "message": "Name, email and password are required" });
  }

  var trimmedName = String(name).trim();
  var normalizedEmail = String(email).trim().toLowerCase();

  if (!NAME_REGEX.test(trimmedName)) {
     res.json({
      "message": "Name must contain only letters and spaces (no numbers or special characters).",
    });
  }
  if (!EMAIL_REGEX.test(normalizedEmail)) {
    res.json({ "message": "Invalid email format" });
  }
  if (String(password).length < 6) {
     res.json({ "message": "Password must be at least 6 characters" });
  }

  var existingUser = await db.collection("Users").findOne({ email: normalizedEmail });
  if (existingUser) {
    res.json({ "message": "Email already registered" });
  }

  var hashedPassword = await bcrypt.hash(String(password), 10);

  // Role and income are set by the server only; anything the client sends for them is ignored
  var newUser = {
    name: trimmedName,
    email: normalizedEmail,
    password: hashedPassword,
    role: DEFAULT_ROLE,
    income: DEFAULT_INCOME,
    currency: DEFAULT_CURRENCY,
    createdAt: new Date(),
  };

  var result = await db.collection("Users").insertOne(newUser);

  var token = jwt.sign(
    { id: result.insertedId, email: normalizedEmail, role: DEFAULT_ROLE },
    process.env.JWT_SECRET,
    { expiresIn: "1h" }
  );

  return res.json({
    "message": "success",
    "message": `Your role is ${DEFAULT_ROLE}`,
    "token": token,
    "data": {
      "id": result.insertedId,
      "name": trimmedName,
      "email": normalizedEmail,
      "role": DEFAULT_ROLE,
      "income": DEFAULT_INCOME,
      "currency": DEFAULT_CURRENCY,
    },
  });
});

// LOGIN
router.post("/login", async (req, res) => {
  var { email, password } = req.body || {};

  if (!email || !password) {
    res.json({ "message": "Email and password are required" });
  } else {
    var normalizedEmail = String(email).trim().toLowerCase();

    if (!EMAIL_REGEX.test(normalizedEmail)) {
      res.json({ "message": "Invalid email format" });
    } else {
      var user = await db.collection("Users").findOne({ email: normalizedEmail });

      if (!user || !user.password) {
        res.json({ "message":"Invalid email or password" });
      } else {
        var passwordMatch = await bcrypt.compare(password, user.password);

        if (!passwordMatch) {
          res.json({ "message":"Invalid email or password" });
        } else {
          var token = jwt.sign(
            { id: user._id, email: user.email, role: user.role },
            process.env.JWT_SECRET,
            { expiresIn: "1h" }
          );

          res.json({
            "message": `success welcome back ${user.role}`,
            "token": token,
            "user": {
              "id": user._id,
              "name": user.name,
              "email": user.email,
              "role": user.role,
            },
          });
        }
      }
    }
  }
});

// FORGOT PASSWORD
router.post("/forgot-password", async (req, res) => {
  var { email } = req.body || {};

  if (!email) {
    res.json({ "message": "Kindly provide your email address" });
  } else {
    var normalizedEmail = String(email).trim().toLowerCase();
    var user = await db.collection("Users").findOne({ email: normalizedEmail });

    // Don't reveal whether the email exists — avoids account enumeration
    if (!user) {
      res.json({
        "message": "successsfully Logged in",
        "info": "If that email is registered, a reset link has been sent",
      });
    } else {
      var token = crypto.randomBytes(32).toString("hex");
      var expiresAt = Date.now() + 10 * 60 * 1000; // 10 min

      await db.collection("Users").updateOne(
        { email: normalizedEmail },
        { $set: { resetToken: token, resetTokenExpiresAt: expiresAt } }
      );

      await sendResetLink(normalizedEmail, token);

      res.json({
        "message": "success",
        "info": "If that email is registered, a reset link has been sent",
      });
    }
  }
});

// UPDATE PASSWORD
router.post("/update-password", async (req, res) => {
  var { token, newPassword } = req.body || {};

  if (!newPassword || !token) {
    res.json({ "message": "New password and token are required" });
  } else if (newPassword.length < 6) {
    res.json({ "message": "Password must be at least 6 characters" });
  } else {
    var user = await db.collection("Users").findOne({ resetToken: token });

    if (!user) {
      res.json({ "message": "Invalid or used link" });
    } else if (Date.now() > user.resetTokenExpiresAt) {
      res.json({ "message": "fail", "error": "Link expired" });
    } else {
      var hashedPassword = await bcrypt.hash(newPassword, 10);

      await db.collection("Users").updateOne(
        { _id: user._id },
        {
          $set: { password: hashedPassword },
          $unset: { resetToken: "", resetTokenExpiresAt: "" },
        }
      );

      res.json({ "message": "success", "info": "Password updated successfully" });
    }
  }
});

// CONTACT FORM
router.post("/contact-form", async (req, res) => {
  var { name, email, message } = req.body || {};

  if (!name || !email || !message) {
    res.json({ "message": "fail", "error": "All fields are required" });
  } else {
    var trimmedName = String(name).trim();
    var normalizedEmail = String(email).trim().toLowerCase();
    var trimmedMessage = String(message).trim();

    if (!/^[A-Za-z]+(?: [A-Za-z]+)*$/.test(trimmedName)) {
      res.json({
        "message": "fail",
        "error": "Name must contain only letters and spaces (no numbers or special characters).",
      });
    } else if (!EMAIL_REGEX.test(normalizedEmail)) {
      res.json({ "message": "fail", "error": "Invalid email format" });
    } else if (trimmedMessage.length < 5) {
      res.json({ "message": "fail", "error": "Message is too short" });
    } else {
      var result = await db.collection("contact").insertOne({
        name: trimmedName,
        email: normalizedEmail,
        message: trimmedMessage,
        createdAt: new Date(),
      });

      if (!result.acknowledged) {
        res.json({ "message": "fail", "error": "Could not save message" });
      } else {
        res.json({ "message": "success", "id": result.insertedId });
      }
    }
  }
});

module.exports = router;