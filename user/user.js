var express = require("express");
var router = express.Router();
var bcrypt = require("bcrypt");
var jwt = require("jsonwebtoken");
// var PDFDocument = require("pdfkit");
var buildTicketPdf = require("../service/ticketpdf.js").buildTicketPdf;
var axios = require("axios");
var sendemail = require("../service/emailservice.js");
var { MongoClient, ObjectId } = require("mongodb");
var crypto = require("crypto");
var { sendResetLink } = require("../controller/sendemail");
var verifyToken = require("../middleware/auth");
var { ConnectToDb } = require("../mongo");

// ---------- Database connection ----------
var mongoserver = new MongoClient(process.env.MONGO_URL);
var db = mongoserver.db("Eproject");

// register default values for new users
var NAME_REGEX = /^[A-Za-z]+(?: [A-Za-z]+)*$/;
var EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
var DEFAULT_ROLE = "attendee";
var DEFAULT_INCOME = 1000; // starting balance for every new user
var DEFAULT_CURRENCY = "PKR";

// 1. Register: save the user as "pending" and send the email
// 1. Register: save the user as "pending" and send the email
router.post("/register", async (req, res) => {
  var body = req.body || {};
  var name = String(body.name || "").trim();
  var email = String(body.email || "").trim().toLowerCase();
  var password = String(body.password || "");
  var confirmpassword = String(body.confirmpassword || "");
  var error = "";

  if (!name || !email || !password || !confirmpassword) {
    error = "Name, email, password and confirm password are required";
  } else if (!NAME_REGEX.test(name)) {
    error = "Name must contain only letters and spaces";
  } else if (!EMAIL_REGEX.test(email)) {
    error = "Invalid email format";
  } else if (password.length < 6) {
    error = "Password must be at least 6 characters";
  } else if (password !== confirmpassword) {
    error = "Password and confirm password do not match";
  }

  if (error) {
    res.json({ "success": false, "message": error });
  } else {
    var db = await ConnectToDb();
    var existingUser = await db.collection("users").findOne({ "email": email });

    if (existingUser && existingUser.status !== "pending") {
      res.json({ "success": false, "message": "Email already registered" });
    } else {
      var token = jwt.sign({ "email": email }, process.env.CONFIRM_SECRET, { "expiresIn": "1d" });
      var link = process.env.FRONTEND_URL + "/register?token=" + token;
      var hashedPassword = await bcrypt.hash(password, 10);

      // secret key that only this browser receives, it is used to check the status later
      var pollKey = crypto.randomBytes(24).toString("hex");
      var pollKeyHash = crypto.createHash("sha256").update(pollKey).digest("hex");

      if (!existingUser) {
        await db.collection("users").insertOne({
          "name": name,
          "email": email,
          "password": hashedPassword,
          "role": DEFAULT_ROLE,
          "income": DEFAULT_INCOME,
          "currency": DEFAULT_CURRENCY,
          "status": "pending",
          "pollKeyHash": pollKeyHash,
          "createdAt": new Date()
        });
      } else {
        // registered before but never confirmed: keep the newest name and password
        await db.collection("users").updateOne(
          { "email": email },
          { "$set": { "name": name, "password": hashedPassword, "pollKeyHash": pollKeyHash } }
        );
      }

      var message =
        "<p>Press the button to confirm your registration.</p>" +
        '<a href="' + link + '">Confirm</a>';

      sendemail(email, "Confirm your registration", message, async (err) => {
        if (err) {
          console.log(err.message);
          if (!existingUser) {
            await db.collection("users").deleteOne({ "email": email });
          }
          res.json({ "success": false, "message": "Could not send email, please try again" });
        } else {
          res.json({
            "success": true,
            "message": "Please check your email and press Confirm to complete your registration.",
            "pollKey": pollKey
          });
        }
      });
    }
  }
});

// 2. Confirm: runs when the page opened from the email link calls it
router.get("/confirm", async (req, res) => {
  var token = String(req.query.token || "").trim();

  if (!token) {
    res.json({ "success": false, "message": "Invalid or expired link" });
  } else {
    jwt.verify(token, process.env.CONFIRM_SECRET, async (err, data) => {
      if (err) {
        res.json({ "success": false, "message": "Invalid or expired link" });
      } else {
        var db = await ConnectToDb();

        // only a pending user can be confirmed
        var result = await db.collection("users").updateOne(
          { "email": data.email, "status": "pending" },
          { "$set": { "status": "confirmed", "confirmedAt": new Date() } }
        );

        if (result.matchedCount === 1) {
          res.json({ "success": true, "message": "Your email is confirmed. You can go back to the other tab." });
        } else {
          var user = await db.collection("users").findOne({ "email": data.email });

          if (user && user.status === "confirmed") {
            res.json({ "success": true, "message": "Your email is already confirmed." });
          } else {
            res.json({ "success": false, "message": "Account not found or not allowed to confirm" });
          }
        }
      }
    });
  }
});

// 3. Status: the modal asks this every few seconds, when confirmed it returns the login token
router.get("/register-status", async (req, res) => {
  var email = String(req.query.email || "").trim().toLowerCase();
  var key = String(req.query.key || "");
  var keyHash = crypto.createHash("sha256").update(key).digest("hex");

  var db = await ConnectToDb();
  var user = await db.collection("users").findOne({ "email": email });

  if (!user || !user.pollKeyHash || user.pollKeyHash !== keyHash) {
    res.json({ "success": false, "status": "invalid", "message": "Invalid request" });
  } else if (user.status === "pending") {
    res.json({ "success": true, "status": "pending" });
  } else if (user.status === "confirmed") {
    var loginToken = jwt.sign({ "id": String(user._id) }, process.env.JWT_SECRET, { "expiresIn": "7d" });

    // the key works only once
    await db.collection("users").updateOne({ "_id": user._id }, { "$unset": { "pollKeyHash": "" } });

    res.json({
      "success": true,
      "status": "confirmed",
      "token": loginToken,
      "user": { "id": String(user._id), "name": user.name, "email": user.email, "role": user.role }
    });
  } else {
    res.json({ "success": false, "status": "invalid", "message": "Account can not be used" });
  }
});

// --------------------------------------user login--------------------------------------
router.post("/login", async (req, res) => {
  var { email, password } = req.body || {};
  var normalizedEmail = String(email).trim().toLowerCase();

  if (!email || !password) {
    res.json({ message: "Email and password are required" });
  } else if (!EMAIL_REGEX.test(normalizedEmail)) {
    res.json({ message: "Invalid email format" });
  } else {
    var user = await db.collection("users").findOne({ email: normalizedEmail });
    var isMatch = user && user.password && (await bcrypt.compare(String(password), user.password));

    if (!isMatch) {
      res.json({ message: "Invalid email or password" });
    } else if (user.status === "pending") {
      res.json({ message: "Please confirm your email first" });
    } else if (user.role !== "attendee" && user.role !== "exhibitor" && user.role !== "admin") {
      res.json({ message: "Role must be attendee, exhibitor or admin" });
    } else {
      var token = jwt.sign(
        { id: user._id, email: user.email, role: user.role },
        process.env.JWT_SECRET,
        { expiresIn: "1h" }
      );

      var welcome = "Welcome admin";
      if (user.role === "attendee") {
        welcome = "Welcome to the exhibition attendee";
      } else if (user.role === "exhibitor") {
        welcome = "Welcome exhibitor";
      }

      res.json({
        "message": welcome,
        "token": token,
        "user": { "id": user._id, "name": user.name, "email": user.email, "role": user.role },
      });
    }
  }
});

// ---------------------------------STEP 1: send the code------------------------------------
router.post("/forget-password", async (req, res) => {
  var { email } = req.body || {};

  if (!email) {
    res.json({ message: "Email is required" });
  } else {
    var normalizedEmail = String(email).trim().toLowerCase();
    var user = await db.collection("users").findOne({ email: normalizedEmail });

    if (user) {
      var otp = crypto.randomInt(100000, 1000000); // 6 digits
      var otpHash = await bcrypt.hash(String(otp), 10);

      await db.collection("users").updateOne(
        { email: normalizedEmail },
        {
          $set: {
            resetOtpHash: otpHash,
            resetOtpExpires: Date.now() + 5 * 60 * 1000, // 5 minutes
            resetAttempts: 0,
          },
        }
      );

      var message =
        "<p>You have requested to reset your password.</p>" +
        "<p>OTP: <b>" + otp + "</b></p>" +
        "<p>This code expires in 60 seconds.</p>";

      sendemail(normalizedEmail, "Reset your password", message, (err) => {
        if (err) {
          console.log("Forgot password email error:", err.message);
        }
      });
    }

    // same reply whether the email exists or not
    res.json({ message: "If this email is registered, a code has been sent." });
  }
});

//-------------------------- STEP 2: check the code------------------------------------------
router.post("/verifyotp", async (req, res) => {
  var { email, code } = req.body || {};

  if (!email || !code) {
    res.json({ message: "Email and code are required" });
  } else {
    var normalizedEmail = String(email).trim().toLowerCase();
    var user = await db.collection("users").findOne({ email: normalizedEmail });

    if (!user || !user.resetOtpHash) {
      res.json({ message: "Invalid or expired code" });
    } else if (Date.now() > user.resetOtpExpires) {
      res.json({ message: "This code has expired. Request a new one." });
    } else {
      // count this attempt first, only if fewer than 5 have been made
      var attempt = await db.collection("users").updateOne(
        { _id: user._id, resetAttempts: { $lt: 5 } },
        { $inc: { resetAttempts: 1 } }
      );

      if (attempt.modifiedCount === 0) {
        res.json({ message: "Too many wrong attempts. Request a new code." });
      } else {
        var codeMatched = await bcrypt.compare(String(code).trim(), user.resetOtpHash);

        if (!codeMatched) {
          res.json({ message: "Wrong code. Please try again." });
        } else {
          await db.collection("users").updateOne(
            { _id: user._id },
            {
              $set: { resetAllowed: true },
              $unset: { resetOtpHash: "", resetOtpExpires: "", resetAttempts: "" },
            }
          );

          var resetToken = jwt.sign(
            { email: user.email, purpose: "reset" },
            process.env.SECRET_KEY,
            { expiresIn: "10m" }
          );
          res.json({ resetToken: resetToken });
        }
      }
    }
  }
});

//-------------------------- STEP 3: set the new password------------------------------------------
router.post("/resetpassword", async (req, res) => {
  var { resetToken, password, confirmpassword } = req.body || {};

  if (!resetToken || !password || !confirmpassword) {
    res.json({ message: "Reset token, password and confirm password are required" });
  } else if (String(password).length < 8 || String(password).length > 72) {
    res.json({ message: "Password must be 8 to 72 characters" });
  } else if (password !== confirmpassword) {
    res.json({ message: "Passwords do not match" });
  } else {
    jwt.verify(String(resetToken), process.env.SECRET_KEY, async (err, decoded) => {
      if (err || decoded.purpose !== "reset") {
        res.json({ message: "Your reset session expired. Please start again." });
      } else {
        var hashedPassword = await bcrypt.hash(String(password), 10);

        // resetAllowed makes the token work only once
        var result = await db.collection("users").updateOne(
          { email: decoded.email, resetAllowed: true },
          { $set: { password: hashedPassword }, $unset: { resetAllowed: "" } }
        );

        if (result.modifiedCount === 0) {
          res.json({ message: "This reset link was already used. Please start again." });
        } else {
          res.json({ message: "Password updated successfully" });
        }
      }
    });
  }
});




//----------------------------------------------------- CONTACT FORM -----------------------------------------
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

//------------------------------------- user gets the list of all expos--------------------------------
router.get("/viewexpos", async (req, res) => {
  var expos = await db.collection("expos").aggregate([
    {
      $project: {
        _id: 0,
        title: 1,
        description: 1,
        theme: 1,
        category: 1,
        venue: 1,
        startDate: 1,
        endDate: 1
      }
    }
  ]).toArray();

  if (expos.length === 0) {
    res.json({ "message": "No expos found" });
  } else {
    res.json({ "message": "success", "data": expos });
  }
});

// ---------- Attendee registers for an expo ----------
// -------------------------- Attendee registers for an expo --------------------------
router.post("/register-exhibition", (req, res) => {
  var data = req.body || {};
  var token = String(data.token || "").trim();
  var exhibitionId = String(data.exhibitionId || data.exhibitionid || "").trim();

  if (!token) {
    res.json({ "message": "Please login first" });
  } else if (!ObjectId.isValid(exhibitionId)) {
    res.json({ "message": "Invalid exhibition id" });
  } else {
    jwt.verify(token, process.env.JWT_SECRET, async (err, decoded) => {
      if (err) {
        return res.json({ "message": "Please login first", "reason": err.message });
      }

      try {
        var db = await ConnectToDb();

        var user = await db.collection("users").findOne({ "_id": new ObjectId(decoded.id) });

        if (!user) {
          return res.json({ "message": "No user was found" });
        }
        if (user.status === "pending") {
          return res.json({ "message": "Please confirm your email first" });
        }
        if (user.role !== "attendee") {
          return res.json({ "message": "Only an attendee can register for an exhibition" });
        }

        var expo = await db.collection("expos").findOne({ "_id": new ObjectId(exhibitionId) });

        if (!expo) {
          return res.json({ "message": "Exhibition was not found" });
        }
        if (expo.status !== "approved") {
          return res.json({ "message": "This exhibition is not approved yet" });
        }

        var old = await db.collection("Registrations").findOne({
          "exhibitionid": expo._id,
          "userid": user._id
        });

        if (old) {
          return res.json({ "message": "You have already registered" });
        }

        var now = new Date();
        var userName = user.name || user.email;
        var exhibitionName = expo.title;

        var result = await db.collection("Registrations").insertOne({
          "exhibitionid": expo._id,
          "exhibitionName": exhibitionName,
          "userid": user._id,
          "userName": userName,
          "registeredAt": now
        });

        var exhibitorText = userName + " registered for " + exhibitionName + ".";
        var attendeeText = "You have registered for " + exhibitionName + ".";

        // notification 1: for the exhibitor who created the expo
        // notification 2: for the attendee
        var exhibitorNotification = {
          "sendTo": "exhibitor",
          "type": "new_registration",
          "exhibitorid": expo.createdBy && expo.createdBy.userid,
          "exhibitionid": expo._id,
          "exhibitionName": exhibitionName,
          "registrationid": result.insertedId,
          "userid": user._id,
          "userName": userName,
          "title": "New registration",
          "message": exhibitorText,
          "isRead": false,
          "createdAt": now
        };

        var attendeeNotification = {
          "sendTo": "attendee",
          "type": "registration_success",
          "userid": user._id,
          "userName": userName,
          "exhibitionid": expo._id,
          "exhibitionName": exhibitionName,
          "registrationid": result.insertedId,
          "title": "Registration successful",
          "message": attendeeText,
          "isRead": false,
          "createdAt": now
        };

        var notificationResult = await db.collection("Notifications").insertMany([
          exhibitorNotification,
          attendeeNotification
        ]);

        exhibitorNotification["_id"] = notificationResult.insertedIds[0];
        attendeeNotification["_id"] = notificationResult.insertedIds[1];

        res.json({
          "message": "Registered successfully",
          "registrationid": result.insertedId,
          "userName": userName,
          "exhibitionName": exhibitionName,
          "notification": attendeeText,
          "notifications": {
            "attendee": attendeeNotification,
            "exhibitor": exhibitorNotification
          },
          "exhibition": {
            "id": expo._id,
            "name": expo.title,
            "date": expo.startDate,
            "payment": expo.expoType,
            "amount": expo.amount,
            "currency": expo.currency
          }
        });
      } catch (error) {
        console.log("Register exhibition failed:", error.message);
        res.json({ "message": "Could not register for the exhibition" });
      }
    });
  }
});4




// ------------------------------ Attendee views booths of an expo ----------------------
router.get("/expos/:id/booths", async (req, res) => {
  var expoId = req.params.id;

  if (!ObjectId.isValid(expoId)) {
    res.json({
      "message": "fail",
      "error": "Invalid Expo ID"
    });
  } else {
    var db = await ConnectToDb();

    var expo = await db.collection("expos").findOne({
      "_id": new ObjectId(expoId)
    });

    if (!expo) {
      res.json({
        "message": "fail",
        "error": "Expo not found"
      });
    } else {
      var booths = await db.collection("booths")
        .find({ "expoId": new ObjectId(expoId) })
        .toArray();

      var boothList = booths.map(function (booth) {
        return {
          "_id": booth._id,
          "expoId": booth.expoId,
          "boothNumber": booth.boothNumber,
          "venue": booth.venue,
          "hallNumber": booth.hallNumber
        };
      });

      res.json({
        "message": "success",
        "total": boothList.length,
        "data": boothList
      });
    }
  }
});
// ---------------------------------- Attendee views own exhibitions ----------------------
router.post("/my-exhibitions", async (req, res) => {
  var token = String((req.body || {}).token || "").trim();

  jwt.verify(token, process.env.JWT_SECRET, async (err, decoded) => {
    if (err) {
      res.json({ "message": "Please login first", "reason": err.message });
    } else {
      var user = await db.collection("users").findOne({ _id: new ObjectId(decoded.id) });
      var list = await db.collection("Registrations").aggregate([
        { $match: { userid: new ObjectId(decoded.id) } },
        {
          $lookup: {
            from: "expos",
            localField: "exhibitionid",
            foreignField: "_id",
            as: "expo"
          }
        },
        { $unwind: "$expo" },
        { $sort: { registeredAt: -1 } } // newest first
      ]).toArray();

      if (!user || user.role !== "attendee") {
        res.json({ "message": "Only an attendee can view registrations" });
      } else if (list.length === 0) {
        res.json({ "message": "You have not registered for any exhibition" });
      } else {
        var data = list.map((item) => {
          return {
            "registrationid": item._id,
            "registrationStatus": item.status,
            "registeredAt": item.registeredAt,
            "expoid": item.expo._id,
            "title": item.expo.title,
            "description": item.expo.description,
            "theme": item.expo.theme,
            "category": item.expo.category,
            "venue": item.expo.venue,
            "boothNumber": item.expo.boothNumber,
            "startDate": item.expo.startDate,
            "endDate": item.expo.endDate,
            "expoType": item.expo.expoType,
            "amount": item.expo.amount,
            "currency": item.expo.currency,
            "expoStatus": item.expo.status,
            "ticketAvailable": item.expo.status === "approved"
          };
        });

        res.json({
          "message": "success",
          "attendee": { "name": user.name, "email": user.email },
          "total": data.length,
          "data": data
        });
      }
    }
  });
});


// -------------------------- Email the expo details of an approved registration to the attendee --------------------------
router.post("/ticket/:id", (req, res) => {
  var id = req.params.id;
  var body = req.body || {};
  var token = String(body.token || "").trim();
  var typedEmail = String(body.email || "").trim();
  var emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

  jwt.verify(token, process.env.JWT_SECRET, async (err, decoded) => {
    if (err) {
      return res.json({ "message": "Please login first", "reason": err.message });
    }
    if (!ObjectId.isValid(id)) {
      return res.json({ "message": "Invalid registration id" });
    }
    if (typedEmail !== "" && !emailPattern.test(typedEmail)) {
      return res.json({ "message": "Please enter a valid email address" });
    }

    try {
      var userid = new ObjectId(decoded.id);
      var registration = await db.collection("Registrations").findOne({ _id: new ObjectId(id), userid: userid });

      if (!registration) {
        return res.json({ "message": "Registration not found" });
      }

      var expo = await db.collection("expos").findOne({ _id: registration.exhibitionid });
      var user = await db.collection("users").findOne({ _id: userid });

      if (!expo || !user) {
        return res.json({ "message": "Exhibition or user was not found" });
      }
      if (expo.status !== "approved") {
        return res.json({ "message": "Details are available only when the expo is approved" });
      }

      // typed address if given, otherwise the attendee's registered email
      var sendTo = typedEmail !== "" ? typedEmail : user.email;
      var price = expo.expoType === "paid" ? expo.currency + " " + expo.amount : "Free";

      var subject = "Your ticket - " + expo.title;

      var message =
        "<p>Dear " + (user.name || user.email) + ",</p>" +
        "<p>Here are the complete details of <b>" + expo.title + "</b>:</p>" +
        "<table cellpadding='6' style='border-collapse:collapse;'>" +
          "<tr><td><b>Exhibition</b></td><td>" + expo.title + "</td></tr>" +
          "<tr><td><b>Description</b></td><td>" + (expo.description || "-") + "</td></tr>" +
          "<tr><td><b>Venue</b></td><td>" + (expo.venue || "-") + "</td></tr>" +
          "<tr><td><b>Booth No</b></td><td>" + (expo.boothNumber || "-") + "</td></tr>" +
          "<tr><td><b>Start date</b></td><td>" + new Date(expo.startDate).toDateString() + "</td></tr>" +
          "<tr><td><b>End date</b></td><td>" + new Date(expo.endDate).toDateString() + "</td></tr>" +
          "<tr><td><b>Type</b></td><td>" + (expo.expoType || "-") + "</td></tr>" +
          "<tr><td><b>Price</b></td><td>" + price + "</td></tr>" +
          "<tr><td><b>Ticket / Registration No</b></td><td>" + id + "</td></tr>" +
        "</table>";

      var attachments;

      try {
        var pdf = await buildTicketPdf({ id: id, expo: expo, user: user, registration: registration });

        attachments = [
          {
            filename: "ticket-" + id + ".pdf",
            content: pdf,
            contentType: "application/pdf"
          }
        ];
        message += "<p>Your ticket is attached as a PDF. Please bring it (printed or on your phone) to the event.</p>";
      } catch (pdfError) {
        // the PDF failed, so send the details without the attachment
        console.log("PDF error:", pdfError);
      }

      sendemail(sendTo, subject, message, (mailError) => {
        if (mailError) {
          console.log("Email error:", mailError);
          return res.json({ "message": "Could not send the email", "reason": mailError.message });
        }

        res.json({
          "message": "Expo details sent to " + sendTo + (attachments ? "" : " (without the PDF)")
        });
      }, attachments);
    } catch (error) {
      console.log("Ticket failed:", error);
      res.json({ "message": "Could not send the ticket", "reason": error.message });
    }
  });
});

// --------------------------- user can view his profile--------------------------
router.get("/profile/:id", async (req, res) => {
  var id = req.params.id;

  if (!ObjectId.isValid(id)) {
    res.json({ "message": "Invalid user id" });
  }
  else {
    var user = await db.collection("users").findOne({ _id: new ObjectId(id) });

    if (!user) {
      res.json({ "message": "User not found" });
    }
    else {
      res.json({ "user": user });
    }
  }
});

//---------- user can update his profile------------------------------
router.put("/profile/:id", async (req, res) => {
  var id = req.params.id;
  var updates = Object.assign({}, req.body);
  var token = String(updates.token || "").trim();
  var decoded;

  var escapeHtml = (value) =>
    String(value).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

  try {
    decoded = jwt.verify(token, process.env.JWT_SECRET);
  } catch (err) {
    return res.json({ "message": "Please login first", "reason": err.message });
  }

  if (!ObjectId.isValid(id)) return res.json({ "message": "Invalid user id" });
  if (decoded.id !== id) return res.json({ "message": "You can only update your own profile" });

  // these fields cannot be changed from here
  ["token", "_id", "role", "password", "status", "email"].forEach((field) => delete updates[field]);

  var fields = Object.keys(updates);

  if (fields.length === 0) return res.json({ "message": "No data was entered" });
  if (fields.some((field) => field.startsWith("$") || field.includes("."))) {
    return res.json({ "message": "Invalid field name" });
  }

  try {
    var user = await db.collection("users").findOne({ _id: new ObjectId(id) });
    if (!user) return res.json({ "message": "User not found" });

    await db.collection("users").updateOne({ _id: user._id }, { $set: updates });

    var message = "Your profile has been updated. Changed: " + fields.join(", ") + ".";

    // 1. Save the notification
    var notification = {
      "sendTo": user.role,
      "userid": user._id,
      "title": "Profile updated",
      "message": message,
      "isRead": false,
      "createdAt": new Date()
    };
    await db.collection("Notifications").insertOne(notification);

    // 2. Send the email
    var html = "<p>Dear " + escapeHtml(updates.name || user.name || user.email) + ",</p>" +
      "<p>" + escapeHtml(message) + "</p>" +
      "<p>If you did not make this change, please contact the admin.</p>";

    sendemail(user.email, "Your profile has been updated", html, (mailError) => {
      console.log(mailError ? "Email failed: " + mailError.message : "Email sent to " + user.email);

      res.json({
        "message": "Profile updated successfully",
        "notification": notification,
        "emailSent": !mailError,
        "emailError": mailError ? mailError.message : null
      });
    });
  } catch (error) {
    console.log("Profile update failed:", error.stack);
    res.json({ "message": "Could not update the profile", "reason": error.message });
  }
});


router.get("/exhibitors", verifyToken, async (req, res) => {
  var search = req.query.search;
  var category = req.query.category;

  // Empty filter: if nothing is sent, all exhibitors are returned
  var filter = {};

  // If search is sent, look for it in companyName
  if (search) {
    filter["companyName"] = { "$regex": search, "$options": "i" };
  }

  // If category is sent, return only exhibitors of that category
  if (category) {
    filter["category"] = category;
  }

  var db = await ConnectToDb();

  var exhibitors = await db
    .collection("exhibitors")
    .find(filter)
    .toArray();

  res.json({
    "message": "success",
    "total": exhibitors.length,
    "exhibitors": exhibitors
  });
});

module.exports = router;