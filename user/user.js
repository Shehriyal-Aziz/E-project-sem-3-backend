const express = require("express");
const router = express.Router();
const bcrypt = require("bcrypt");
const { ObjectId } = require("mongodb");
const verifyToken = require("../middleware/auth");
const jwt = require("jsonwebtoken");
const { ConnectToDb } = require("../mongo");
const crypto = require("crypto");
const { sendResetLink } = require("../controller/sendemail");

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// REGISTER
router.post("/register", async (req, res) => {
  try {
    const { name, email, password } = req.body || {};

    if (!name || !email || !password) {
      return res
        .status(400)
        .json({ msg: "fail", error: "All fields are required" });
    }

    const trimmedName = String(name).trim();
    const normalizedEmail = String(email).trim().toLowerCase();

    if (!EMAIL_REGEX.test(normalizedEmail)) {
      return res
        .status(400)
        .json({ msg: "fail", error: "Invalid email format" });
    }

    if (password.length < 6) {
      return res
        .status(400)
        .json({ msg: "fail", error: "Password must be at least 6 characters" });
    }

    const db = await ConnectToDb();
    const existingUser = await db.collection("user").findOne({ email: normalizedEmail });
    if (existingUser) {
      return res
        .status(400)
        .json({ msg: "fail", error: "Email already registered" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const result = await db.collection("user").insertOne({
      name: trimmedName,
      email: normalizedEmail,
      password: hashedPassword,
      role: "user", // never trust client-provided role
      createdAt: new Date(),
    });

    res.status(201).json({
      msg: "success",
      data: {
        id: result.insertedId,
        name: trimmedName,
        email: normalizedEmail,
        role: "user",
      },
    });
  } catch (err) {
    console.error("Register error:", err);
    res.status(500).json({ msg: "fail", error: "Something went wrong, please try again" });
  }
});
// LOGIN
router.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body || {};

    if (!email || !password) {
      return res
        .status(400)
        .json({ msg: "fail", error: "Email and password are required" });
    }

    const normalizedEmail = String(email).trim().toLowerCase();

    if (!EMAIL_REGEX.test(normalizedEmail)) {
      return res
        .status(400)
        .json({ msg: "fail", error: "Invalid email format" });
    }

    const db = await ConnectToDb();
    const user = await db.collection("user").findOne({ email: normalizedEmail });

    if (!user || !user.password) {
      return res
        .status(401)
        .json({ msg: "fail", error: "Invalid email or password" });
    }

    const passwordMatch = await bcrypt.compare(password, user.password);
    if (!passwordMatch) {
      return res
        .status(401)
        .json({ msg: "fail", error: "Invalid email or password" });
    }

    const token = jwt.sign(
      { id: user._id, email: user.email, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: "1h" }
    );

    res.status(200).json({
      msg: `success welcome back ${user.role}`,
      token,
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role,
      },
    });
  } catch (err) {
    console.error("Login error:", err);
    res.status(500).json({ msg: "fail", error: "Something went wrong, please try again" });
  }
});
// FORGOT PASSWORD
router.post("/forgot-password", async (req, res) => {
  try {
    const { email } = req.body || {};

    if (!email) {
      return res.status(400).json({ msg: "fail", error: "Email is required" });
    }

    const normalizedEmail = String(email).trim().toLowerCase();
    const db = await ConnectToDb();
    const user = await db.collection("user").findOne({ email: normalizedEmail });

    // Don't reveal whether the email exists — avoids account enumeration
    if (!user) {
      return res.status(200).json({
        msg: "success",
        info: "If that email is registered, a reset link has been sent",
      });
    }

    const token = crypto.randomBytes(32).toString("hex");
    const expiresAt = Date.now() + 10 * 60 * 1000; // 10 min

    await db.collection("user").updateOne(
      { email: normalizedEmail },
      { $set: { resetToken: token, resetTokenExpiresAt: expiresAt } }
    );

    await sendResetLink(normalizedEmail, token);

    res.status(200).json({
      msg: "success",
      info: "If that email is registered, a reset link has been sent",
    });
  } catch (err) {
    console.error("Forgot password error:", err);
    res.status(500).json({ msg: "fail", error: "Something went wrong, please try again" });
  }
});
// UPDATE PASSWORD
router.post("/update-password", async (req, res) => {
  try {
    const { token, newPassword } = req.body || {};

    if (!newPassword || !token) {
      return res.status(400).json({
        msg: "fail",
        error: "New password and token are required",
      });
    }

    if (newPassword.length < 6) {
      return res.status(400).json({
        msg: "fail",
        error: "Password must be at least 6 characters",
      });
    }

    const db = await ConnectToDb();
    const user = await db.collection("user").findOne({ resetToken: token });

    if (!user) {
      return res.status(400).json({ msg: "fail", error: "Invalid or used link" });
    }

    if (Date.now() > user.resetTokenExpiresAt) {
      return res.status(400).json({ msg: "fail", error: "Link expired" });
    }

    const hashedPassword = await bcrypt.hash(newPassword, 10);

    await db.collection("user").updateOne(
      { _id: user._id },
      {
        $set: { password: hashedPassword },
        $unset: { resetToken: "", resetTokenExpiresAt: "" },
      }
    );

    res.status(200).json({ msg: "success", info: "Password updated successfully" });
  } catch (err) {
    console.error("Update password error:", err);
    res.status(500).json({ msg: "fail", error: "Something went wrong, please try again" });
  }
});
// CONTACT FORM
router.post("/contact-form", async (req, res) => {
  try {
    const { name, email, message } = req.body || {};

    if (!name || !email || !message) {
      return res.status(400).json({ msg: "fail", error: "All fields are required" });
    }

    const trimmedName = String(name).trim();
    const normalizedEmail = String(email).trim().toLowerCase();
    const trimmedMessage = String(message).trim();

    if (!EMAIL_REGEX.test(normalizedEmail)) {
      return res.status(400).json({ msg: "fail", error: "Invalid email format" });
    }

    if (trimmedMessage.length < 5) {
      return res.status(400).json({ msg: "fail", error: "Message is too short" });
    }

    const db = await ConnectToDb();
    const result = await db.collection("contact").insertOne({
      name: trimmedName,
      email: normalizedEmail,
      message: trimmedMessage,
      createdAt: new Date(),
    });

    if (!result?.acknowledged) {
      return res.status(500).json({ msg: "fail", error: "Could not save message" });
    }

    return res.status(201).json({ msg: "success", id: result.insertedId });
  } catch (err) {
    console.error("Contact form error:", err);
    return res.status(500).json({ msg: "fail", error: "Something went wrong, please try again" });
  }
});

// GET ALL EXPOS
router.get("/expos", async (req, res) => {
  try {
    const db = await ConnectToDb();

    const expos = await db.collection("expos")
      .find({ status: "Published" })
      .toArray();

    res.status(200).json({
      msg: "success",
      data: expos
    });

  } catch (err) {
    console.error("Get Expos Error:", err);
    res.status(500).json({
      msg: "fail",
      error: "Something went wrong"
    });
  }
});


// GET SINGLE EXPO
router.get("/expos/:id", async (req, res) => {
  try {
    const { ObjectId } = require("mongodb");

    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({
        msg: "fail",
        error: "Invalid Expo ID"
      });
    }

    const db = await ConnectToDb();

    const expo = await db.collection("expos").findOne({
      _id: new ObjectId(req.params.id),
      status: "Published"
    });

    if (!expo) {
      return res.status(404).json({
        msg: "fail",
        error: "Expo not found"
      });
    }

    res.status(200).json({
      msg: "success",
      data: expo
    });

  } catch (err) {
    console.error("Get Single Expo Error:", err);
    res.status(500).json({
      msg: "fail",
      error: "Something went wrong"
    });
  }
});

// GET EXPO BOOTHS
router.get("/expos/:id/booths", async (req, res) => {
  try {
    const expoId = req.params.id;

    if (!ObjectId.isValid(expoId)) {
      return res.status(400).json({
        msg: "fail",
        error: "Invalid Expo ID"
      });
    }

    const db = await ConnectToDb();

    const expo = await db.collection("expos").findOne({
      _id: new ObjectId(expoId)
    });

    if (!expo) {
      return res.status(404).json({
        msg: "fail",
        error: "Expo not found"
      });
    }

    const booths = await db.collection("booths")
      .find({ expoId: new ObjectId(expoId) })
      .toArray();

    return res.status(200).json({
      msg: "success",
      total: booths.length,
      data: booths
    });

  } catch (err) {
    console.error("Get Expo Booths Error:", err);
    return res.status(500).json({
      msg: "fail",
      error: "Something went wrong"
    });
  }
});


// REGISTER FOR EXPO
router.post("/register-expo", verifyToken, async (req, res) => {
  try {
    const { expoId } = req.body;

    if (!expoId) {
      return res.status(400).json({
        msg: "fail",
        error: "Expo ID is required"
      });
    }

    if (!ObjectId.isValid(expoId)) {
      return res.status(400).json({
        msg: "fail",
        error: "Invalid Expo ID"
      });
    }

    const db = await ConnectToDb();

    const user = await db.collection("user").findOne({
      _id: new ObjectId(req.user.id)
    });

    if (!user) {
      return res.status(404).json({
        msg: "fail",
        error: "User not found"
      });
    }

    const expo = await db.collection("expos").findOne({
      _id: new ObjectId(expoId),
      status: "Published"
    });

    if (!expo) {
      return res.status(404).json({
        msg: "fail",
        error: "Expo not found or not available"
      });
    }

    const existingRegistration = await db.collection("expoRegistrations").findOne({
      userId: user._id,
      expoId: expo._id
    });

    if (existingRegistration) {
      return res.status(409).json({
        msg: "fail",
        error: "Already registered for this Expo"
      });
    }

    const result = await db.collection("expoRegistrations").insertOne({
      userId: user._id,
      expoId: expo._id,
      status: "Registered",
      registeredAt: new Date()
    });

    return res.status(201).json({
      msg: "success",
      info: "Expo registration successful",
      data: {
        id: result.insertedId,
        userId: user._id,
        expoId: expo._id,
        status: "Registered"
      }
    });

  } catch (err) {
    console.error("Register Expo Error:", err);
    return res.status(500).json({
      msg: "fail",
      error: "Something went wrong"
    });
  }
});


// GET MY EXPO REGISTRATIONS
router.get("/my-registrations", verifyToken, async (req, res) => {
  try {
    const db = await ConnectToDb();

    const userId = new ObjectId(req.user.id);

    const registrations = await db.collection("expoRegistrations")
      .aggregate([
        {
          $match: { userId: userId }
        },
        {
          $lookup: {
            from: "expos",
            localField: "expoId",
            foreignField: "_id",
            as: "expoDetails"
          }
        },
        {
          $unwind: {
            path: "$expoDetails",
            preserveNullAndEmptyArrays: false
          }
        }
      ])
      .toArray();

    return res.status(200).json({
      msg: "success",
      total: registrations.length,
      data: registrations
    });

  } catch (err) {
    console.error("My Registrations Error:", err);
    return res.status(500).json({
      msg: "fail",
      error: "Something went wrong"
    });
  }
});


// GET EXPO SCHEDULES
router.get("/expos/:id/schedules", async (req, res) => {
  try {
    const expoId = req.params.id;

    if (!ObjectId.isValid(expoId)) {
      return res.status(400).json({
        msg: "fail",
        error: "Invalid Expo ID"
      });
    }

    const db = await ConnectToDb();

    const expo = await db.collection("expos").findOne({
      _id: new ObjectId(expoId),
      status: "Published"
    });

    if (!expo) {
      return res.status(404).json({
        msg: "fail",
        error: "Expo not found or not available"
      });
    }

    const schedules = await db.collection("schedules")
      .find({
        expoId: new ObjectId(expoId)
      })
      .sort({ date: 1 })
      .toArray();

    return res.status(200).json({
      msg: "success",
      total: schedules.length,
      data: schedules
    });

  } catch (err) {
    console.error("Get Expo Schedules Error:", err);
    return res.status(500).json({
      msg: "fail",
      error: "Something went wrong"
    });
  }
});

module.exports = router;
