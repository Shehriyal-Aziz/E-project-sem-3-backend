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

//  REGISTER FOR A SESSION
router.post("/register-session", verifyToken, async (req, res) => {
  try {
    // MongoDB Atlas connection
    const db = await ConnectToDb();

    const sessionId = req.body.sessionId;

    // Step 1: sessionId bheji hai ya nahi
    if (!sessionId || !ObjectId.isValid(sessionId)) {
      return res.status(400).json({ message: "Valid sessionId is required" });
    }

    const userId = new ObjectId(req.user.id);

    // Step 2: session database mein hai ya nahi
    const session = await db
      .collection("sessions")
      .findOne({ _id: new ObjectId(sessionId) });

    if (!session) {
      return res.status(404).json({ message: "Session not found" });
    }

    // Step 3: user pehle se register to nahi
    const alreadyRegistered = await db
      .collection("session_registrations")
      .findOne({
        userId: userId,
        sessionId: new ObjectId(sessionId)
      });

    if (alreadyRegistered) {
      return res.status(400).json({ message: "Already registered for this session" });
    }

    // Step 4: seats bhar to nahi gayi
    const totalRegistered = await db
      .collection("session_registrations")
      .countDocuments({ sessionId: new ObjectId(sessionId) });

    if (totalRegistered >= session.capacity) {
      return res.status(400).json({ message: "Session is full" });
    }

    // Step 5: registration save karo
    await db.collection("session_registrations").insertOne({
      userId: userId,
      sessionId: new ObjectId(sessionId),
      createdAt: new Date(),
    });

    return res.status(201).json({
      message: "Registered for session successfully"
    });

  } catch (error) {
    console.error(error);
    return res.status(500).json({ message: "Server error" });
  }
});
// 8. BOOKMARK A SESSION
router.post("/bookmarks", verifyToken, async (req, res) => {
  try {
    const sessionId = req.body.sessionId;

    // Step 1: sessionId check
    if (!sessionId || !ObjectId.isValid(sessionId)) {
      return res.status(400).json({ message: "Valid sessionId is required" });
    }

    const db = await ConnectToDb();
    const userId = new ObjectId(req.user.id);

    // Step 2: session database mein hai ya nahi
    const session = await db
      .collection("sessions")
      .findOne({ _id: new ObjectId(sessionId) });

    if (!session) {
      return res.status(404).json({ message: "Session not found" });
    }

    // Step 3: pehle se bookmark to nahi
    const alreadyBookmarked = await db
      .collection("bookmarks")
      .findOne({ userId: userId, sessionId: new ObjectId(sessionId) });

    if (alreadyBookmarked) {
      return res.status(400).json({ message: "Session already bookmarked" });
    }

    // Step 4: bookmark save karo
    await db.collection("bookmarks").insertOne({
      userId: userId,
      sessionId: new ObjectId(sessionId),
      createdAt: new Date(),
    });

    return res.status(201).json({ message: "Session bookmarked successfully" });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ message: "Server error" });
  }
});

// 9. VIEW BOOKMARKED SESSIONS
router.get("/bookmarks", verifyToken, async (req, res) => {
  try {
    const db = await ConnectToDb();
    const userId = new ObjectId(req.user.id);

    // Step 1: is user ke saare bookmarks nikalo
    const bookmarks = await db
      .collection("bookmarks")
      .find({ userId: userId })
      .toArray();

    // Step 2: har bookmark ki session details dhoondo
    const sessions = [];
    for (const bookmark of bookmarks) {
      const session = await db
        .collection("sessions")
        .findOne({ _id: bookmark.sessionId });

      if (session) {
        sessions.push(session);
      }
    }

    return res.status(200).json({ total: sessions.length, sessions: sessions });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ message: "Server error" });
  }
});

// 10. REMOVE BOOKMARK
router.delete("/bookmarks/:sessionId", verifyToken, async (req, res) => {
  try {
    const sessionId = req.params.sessionId;

    // Step 1: id sahi hai ya nahi
    if (!ObjectId.isValid(sessionId)) {
      return res.status(400).json({ message: "Invalid sessionId" });
    }

    const db = await ConnectToDb();
    const userId = new ObjectId(req.user.id);

    // Step 2: bookmark delete karo
    const result = await db
      .collection("bookmarks")
      .deleteOne({ userId: userId, sessionId: new ObjectId(sessionId) });

    // Step 3: kuch delete hua ya nahi
    if (result.deletedCount === 0) {
      return res.status(404).json({ message: "Bookmark not found" });
    }

    return res.status(200).json({ message: "Bookmark removed successfully" });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ message: "Server error" });
  }
});

// 11. SEARCH / FILTER EXHIBITORS
// Example: GET /user/exhibitors?search=tech&category=food
router.get("/exhibitors", verifyToken, async (req, res) => {
  try {
    const search = req.query.search;
    const category = req.query.category;

    // Khali filter: kuch na bheja to saare exhibitors aayenge
    const filter = {};

    // Agar search bheja hai to companyName mein dhoondo
    if (search) {
      filter.companyName = { $regex: search, $options: "i" };
    }

    // Agar category bheji hai to sirf us category wale lao
    if (category) {
      filter.category = category;
    }

    const db = await ConnectToDb();

    const exhibitors = await db
      .collection("exhibitors")
      .find(filter)
      .toArray();

    return res.status(200).json({
      total: exhibitors.length,
      exhibitors: exhibitors,
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ message: "Server error" });
  }
});

// 12. VIEW EXHIBITOR PROFILE
router.get("/exhibitors/:id", verifyToken, async (req, res) => {
  try {
    const id = req.params.id;

    // Step 1: id sahi hai ya nahi
    if (!ObjectId.isValid(id)) {
      return res.status(400).json({ message: "Invalid exhibitor id" });
    }

    const db = await ConnectToDb();

    // Step 2: exhibitor dhoondo
    const exhibitor = await db
      .collection("exhibitors")
      .findOne({ _id: new ObjectId(id) });

    if (!exhibitor) {
      return res.status(404).json({ message: "Exhibitor not found" });
    }

    return res.status(200).json({ exhibitor: exhibitor });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ message: "Server error" });
  }
});

module.exports = router;
