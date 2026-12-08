var express = require("express");
var bcrypt = require("bcryptjs");
var jwt = require("jsonwebtoken");
var { ObjectId } = require("mongodb");

var EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
var EXH_NAME= /^(?=.*[A-Za-z])[^0-9]+$/;
var DATE = /^\d{4}-\d{2}-\d{2}$/; // YYYY-MM-DD

module.exports = function (db) {
  var router = express.Router();


var get('/login', (req, res) => {
  var data = req.body();
  var email = data.email;
  var password = data.password; 
if (!email || !password) {
    res.json({ "message": "Email and password are required" });
  }
  else {

  // Checks the token and loads the user (with their current role) from the database
  async function verifyToken(req, res, next) {
    var header = req.headers.authorization || "";

    if (!header.startsWith("Bearer ")) {
      res.json({ message: "Please login first" });
    } else {
      var decoded;
      jwt.verify(header.split(" ")[1], process.env.JWT_SECRET, function (err, payload) {
        decoded = err ? null : payload;
      });

      if (!decoded) {
        res.json({ message: "Invalid or expired token, please login again" });
      } else {
        var user = await db.collection("Users").findOne({ _id: new ObjectId(decoded.id) });

        if (!user) {
          res.json({ message: "User not found" });
        } else {
          req.user = user;
          next();
        }
      }
    }
  }

  // Only exhibitors can continue past this check
  function onlyExhibitor(req, res, next) {
    if (req.user.role !== "exhibitor") {
      res.json({ "message": "Access denied. Your role is " + req.user.role });
    } else {
      next();
    }
  }

  /* ---------- POST /login ---------- */
  router.post("/login", async (req, res) => {
    var { email, password } = req.body || {};

    if (!email || !password) {
      res.json({ "message": "Email and password are required" });
    } else {
      var normalizedEmail = String(email).trim().toLowerCase();

      if (!EMAIL.test(normalizedEmail)) {
        res.json({ "message": "Invalid email format" });
      } else {
        var user = await db.collection("Users").findOne({ email: normalizedEmail });

        if (!user) {
          res.json({ "message": "Invalid email or password" });
        } else {
          var passwordMatches = await bcrypt.compare(String(password), user.password);

          if (!passwordMatches) {
            res.json({ "message": "Invalid email or password" });
          } else {
            var token = jwt.sign(
              { id: user._id, email: user.email, role: user.role },
              process.env.JWT_SECRET,
              { expiresIn: "1h" }
            );

            var userData = {
              id: user._id,
              name: user.name,
              email: user.email,
              role: user.role,
            };

            // Role check
            if (user.role === "attendee") {
              console.log(user.email + ": Welcome to the exhibition");
              res.json({
                "message": "success",
                "message": "Welcome to the exhibition",
                "token": token,
                "data": userData,
              });
            } else if (user.role === "exhibitor") {
              console.log(user.email + ": logged in as exhibitor");
              res.json({
                "message": "success",
                "message": "Welcome exhibitor. Please add your exhibition name, start date and booth number.",
                "next": "POST /exhibition",
                "token": token,
                "data": userData,
              });
            } else {
              res.json({
                "message": "success",
                "message": "Your role is " + user.role,
                "token": token,
                "data": userData,
              });
            }
          }
        }
      }
    }
  });

  /* ---------- POST /exhibition (exhibitor only) ---------- */
  // Body: { exhibitionName, startDate: "YYYY-MM-DD", boothNumber }
  router.post("/exhibition", verifyToken, onlyExhibitor, async (req, res) => {
    var { exhibitionName, startDate, boothNumber } = req.body || {};

    var Exh_Name = exhibitionName ? String(exhibitionName).trim() : "";
    var trimmedDate = startDate ? String(startDate).trim() : "";
    var trimmedBooth = boothNumber ? String(boothNumber).trim() : "";

    // All fields required, no empty values
    var errors = {};

    if (!Exh_Name) {
      errors.exhibitionName = "Exhibition name is required";
    } else if (!EXH_NAME.test(Exh_Name)) {
      errors.exhibitionName = "Exhibition name can contain letters and special characters only, no numbers";
    }

    if (!trimmedDate) {
      errors.startDate = "Start date is required";
    } else if (!DATE.test(trimmedDate) || isNaN(new Date(trimmedDate).getTime())) {
      errors.startDate = "Start date must be a valid date in YYYY-MM-DD format";
    }

    if (!trimmedBooth) {
      errors.boothNumber = "Booth number is required";
    }

    if (Object.keys(errors).length > 0) {
      res.json({ message: "Please fill all fields correctly", errors: errors });
    } else {
      var parsedDate = new Date(trimmedDate);

      // The same booth can't be taken twice in the same exhibition
      var boothTaken = await db.collection("Exhibition").findOne({
        exhibitionName: Exh_Name,
        startDate: parsedDate,
        boothNumber: trimmedBooth,
      });

      if (boothTaken) {
        res.json({ "message": "Booth " + trimmedBooth + " is already taken in this exhibition" });
      } else {
        var newExhibition = {
          exhibitionName: Exh_Name,
          startDate: parsedDate,
          boothNumber: trimmedBooth,
          exhibitorId: req.user._id,
          exhibitorName: req.user.name,
          exhibitorEmail: req.user.email,
          createdAt: new Date(),
        };

        var result = await db.collection("Exhibition").insertOne(newExhibition);

        res.json({
          msg: "success",
          message: "Exhibition details added",
          data: { id: result.insertedId, ...newExhibition },
        });
      }
    }
  });

  /* ---------- GET /exhibition (exhibitor's own entries) ---------- */
  router.get("/exhibition", verifyToken, onlyExhibitor, async (req, res) => {
    var list = await db.collection("Exhibition")
      .find({ exhibitorId: req.user._id })
      .sort({ startDate: 1 })
      .toArray();

    res.json({ msg: "success", data: list });
  });

  return router;
};