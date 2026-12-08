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
var ALLOWED_ROLES = ["attendee", "exhibitor"];   // admin is never created from the public register
var DEFAULT_INCOME = 1000;      // starting balance for every new user
var DEFAULT_CURRENCY = "PKR";

router.post("/register", async (req, res) => {
  try {
    var { name, email, password, role } = req.body || {};

    if (!name || !email || !password) {
      return res.status(400).json({ msg: "fail", error: "Name, email and password are required" });
    }

    var trimmedName = String(name).trim();
    var normalizedEmail = String(email).trim().toLowerCase();
    var passwordText = String(password);

    if (trimmedName.length < 2 || trimmedName.length > 60 || !NAME_REGEX.test(trimmedName)) {
      return res.status(400).json({
        msg: "fail",
        error: "Name must be 2 to 60 letters and spaces only (no numbers or special characters)",
      });
    }
    if (!EMAIL_REGEX.test(normalizedEmail)) {
      return res.status(400).json({ msg: "fail", error: "Invalid email format" });
    }
    // bcrypt only uses the first 72 bytes, so longer passwords are refused
    if (passwordText.length < 8 || Buffer.byteLength(passwordText, "utf8") > 72) {
      return res.status(400).json({ msg: "fail", error: "Password must be 8 to 72 characters" });
    }

    // Role: only attendee or exhibitor can be chosen here, never admin
    var chosenRole = DEFAULT_ROLE;
    if (role !== undefined && role !== null && role !== "") {
      chosenRole = String(role).trim().toLowerCase();
      if (chosenRole === "admin") {
        return res.status(403).json({ msg: "fail", error: "Role not allowed" });
      }
      if (!ALLOWED_ROLES.includes(chosenRole)) {
        return res.status(400).json({ msg: "fail", error: "Role must be attendee or exhibitor" });
      }
    }

    var existingUser = await db.collection("Users").findOne({ email: normalizedEmail });
    if (existingUser) {
      return res.status(409).json({ msg: "fail", error: "Email already registered" });
    }

    var hashedPassword = await bcrypt.hash(passwordText, 10);

    // Income and currency are set by the server only; anything the client sends for them is ignored
    var newUser = {
      name: trimmedName,
      email: normalizedEmail,
      password: hashedPassword,
      role: chosenRole,
      income: DEFAULT_INCOME,
      currency: DEFAULT_CURRENCY,
      createdAt: new Date(),
    };

    var result = await db.collection("Users").insertOne(newUser);

    var token = jwt.sign(
      { id: result.insertedId, email: normalizedEmail, role: chosenRole },
      process.env.JWT_SECRET,
      { expiresIn: "1h" }
    );

    return res.status(201).json({
      msg: "success",
      message: `Your role is ${chosenRole}`,
      token: token,
      data: {
        id: result.insertedId,
        name: trimmedName,
        email: normalizedEmail,
        role: chosenRole,
        income: DEFAULT_INCOME,
        currency: DEFAULT_CURRENCY,
      },
    });
  } catch (err) {
    // 11000 = duplicate key (two sign-ups with the same email at the same moment)
    if (err && err.code === 11000) {
      return res.status(409).json({ msg: "fail", error: "Email already registered" });
    }
    console.error("Register error:", err);
    return res.status(500).json({ msg: "fail", error: "Something went wrong, please try again" });
  }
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