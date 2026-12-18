// 1. imports
var express = require("express");
var jwt = require("jsonwebtoken");
var bcrypt = require("bcryptjs");
var multer = require("multer");
var sendemail = require("../service/emailservice.js");
var verifyToken = require("../middleware/auth");
var { isExhibitor } = require("../middleware/auth");
var fs = require("fs");
var path = require("path");
var { MongoClient, ObjectId } = require("mongodb");
var router = express.Router();

// 2. database
var mongoserver = new MongoClient(process.env.MONGO_URL);
var db = mongoserver.db("Eproject");

// 3. upload setup (once)
if (!fs.existsSync("uploads")) {
  fs.mkdirSync("uploads");
}

var storage = multer.diskStorage({
  destination: function (req, file, cb) {
    cb(null, "uploads/");
  },
  filename: function (req, file, cb) {
    cb(null, Date.now() + "-" + file.originalname);
  }
});

var fileFilter = function (req, file, cb) {
  if ((file.fieldname == "image" || file.fieldname == "logo") && file.mimetype.startsWith("image/")) {
    cb(null, true);
  }
  else if (file.fieldname == "document" && file.mimetype == "application/pdf") {
    cb(null, true);
  }
  else {
    cb(null, false);
  }
};

var upload = multer({ storage: storage, fileFilter: fileFilter });
var uploadImage = upload.single("image");
var uploadFields = upload.fields([
  { name: "logo", maxCount: 1 },
  { name: "document", maxCount: 1 }
]);



//-------------------- exhibitor can view his profile ---------------------
// -------------------------- Exhibitor views his own profile --------------------------
router.post("/exhibitor-profile", (req, res) => {
  var body = req.body || {};
  var token = String(body.token || "").trim();

  if (!token) {
    res.json({ "message": "Please login first" });
  } else {
    jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
      if (err) {
        res.json({ "message": "Please login first", "reason": err.message });
      } else if (!ObjectId.isValid(decoded.id)) {
        res.json({ "message": "Invalid token" });
      } else {
        var exhibitorId = new ObjectId(decoded.id);

        db.collection("users").findOne(
          { _id: exhibitorId },
          { projection: { password: 0, otp: 0, resetToken: 0, resetTokenExpiry: 0 } }
        ).then((user) => {
          if (!user) {
            res.json({ "message": "No user was found" });
          } else if (user.role != "exhibitor") {
            res.json({ "message": "Only an exhibitor can view this profile" });
          } else {
            // a few numbers for the profile page
            Promise.all([
              db.collection("expos").countDocuments({
                $or: [{ userid: exhibitorId }, { "createdBy.userid": exhibitorId }]
              }),
              db.collection("expos").countDocuments({
                status: "approved",
                $or: [{ userid: exhibitorId }, { "createdBy.userid": exhibitorId }]
              })
            ]).then((counts) => {
              res.json({
                "user": user,
                "totalExpos": counts[0],
                "approvedExpos": counts[1]
              });
            });
          }
        });
      }
    });
  }
});


// ------------------ exhibitor can update his profile --------------------
router.put("/exhibitor-profile/:id", async (req, res) => {
  var id = req.params.id;
  var body = req.body || {};
  var password = body.password;
  var name = body.name;
  var email = body.email;

  if (!ObjectId.isValid(id)) {
    res.json({ "message": "Invalid user id" });
  }
  else if (!password) {
    res.json({ "message": "Enter your password" });
  }
  else if (!name && !email) {
    res.json({ "message": "Enter a name or email to update" });
  }
  else if (name && !/^[A-Za-z ]+$/.test(name)) {
    res.json({ "message": "Name must contain alphabets only" });
  }
  else {
    var user = await db.collection("users").findOne({ _id: new ObjectId(id) });

    if (!user) {
      res.json({ "message": "No user was found" });
    }
    else if (user.role != "exhibitor") {
      res.json({ "message": "Only an exhibitor can update this profile" });
    }
    else if (!(await bcrypt.compare(String(password), user.password))) {
      res.json({ "message": "Wrong password" });
    }
    else {
      var other = null;
      if (email) {
        other = await db.collection("users").findOne({ email: String(email), _id: { $ne: user._id } });
      }

      if (other) {
        res.json({ "message": "Email is already used by another user" });
      }
      else {
        var changes = {
          "name": String(name || user.name),
          "email": String(email || user.email)
        };

        await db.collection("users").updateOne({ _id: user._id }, { $set: changes });

        // 1. create the notification
        var text = "Your profile has been updated successfully.";
        var notification = {
          "sendTo": "exhibitor",
          "userid": user._id,
          "title": "Profile updated",
          "message": text,
          "isRead": false,
          "createdAt": new Date()
        };

        // insertOne also adds _id to the notification object
        await db.collection("Notifications").insertOne(notification);

        // 2. send the email (to the old address too if it changed)
        var recipients = changes.email === user.email
          ? changes.email
          : [changes.email, user.email];

        var message =
          "<p>Hello " + escapeHtml(changes.name) + ",</p>" +
          "<p>" + text + "</p>" +
          "<p>If you did not make this change, please contact support.</p>";

        sendemail(recipients, "Your profile has been updated", message, (mailError) => {
          if (mailError) {
            console.log("Profile update email error:", mailError.message);
          }

          res.json({
            "message": "Profile updated successfully",
            "user": changes,
            "notification": notification,
            "emailSent": !mailError
          });
        });
      }
    }
  }
});




// -----------------------Exhibitor can view all exhibitions----------------------------
router.get("/exhibitions", async (req, res) => {
  var exhibitions = await db.collection("Exhibitions").find({}).toArray();
  res.json({ "exhibitions": exhibitions });
});

// Exhibitor can view his own exhibitions
router.get("/my-exhibitions/:id", async (req, res) => {
  var id = req.params.id;

  if (!ObjectId.isValid(id)) {
    res.json({ "message": "Invalid user id" });
  }
  else {
    var user = await db.collection("users").findOne({ _id: new ObjectId(id) });

    if (!user) {
      res.json({ "message": "No user was found" });
    }
    else if (user.role != "exhibitor") {
      res.json({ "message": "Only an exhibitor can view these exhibitions" });
    }
    else {
      var exhibitions = await db.collection("Exhibitions").find({ userid: user._id }).toArray();
      res.json({ "total": exhibitions.length, "exhibitions": exhibitions });
    }
  }
});

// -----------------------------user can become an exhibitor---------------------------------------------
router.post("/become-exhibitor", uploadFields, async (req, res) => {
  var body = req.body || {};
  var userid = String(body.userid || "").trim();
  var companyname = String(body.companyname || "").trim();
  var companydescription = String(body.companydescription || "").trim();
  var logo = null;
  var companyDoc = null;

  if (req.files && req.files.logo) {
    logo = req.files.logo[0];
  }
  if (req.files && req.files.document) {
    companyDoc = req.files.document[0];
  }

  if (!userid || !companyname || !companydescription) {
    res.json({ "message": "User id, company name and description are required" });
  } else if (!ObjectId.isValid(userid)) {
    res.json({ "message": "Invalid user id" });
  } else if (!/^[A-Za-z ]+$/.test(companyname)) {
    res.json({ "message": "Company name must contain alphabets only" });
  } else if (!logo) {
    res.json({ "message": "Upload the company logo (image file)" });
  } else if (!companyDoc) {
    res.json({ "message": "Upload the company document (PDF file)" });
  } else {
    var user = await db.collection("users").findOne({ _id: new ObjectId(userid) });

    if (!user) {
      res.json({ "message": "No user was found" });
    } else if (user.role === "exhibitor") {
      res.json({ "message": "You are already an exhibitor" });
    } else if (user.role !== "attendee") {
      res.json({ "message": "Only an attendee can apply to become an exhibitor" });
    } else {
      var old = await db.collection("exhibitors").findOne({ userid: user._id, status: "pending" });

      if (old) {
        res.json({ "message": "Your request is already pending" });
      } else {
        await db.collection("exhibitors").insertOne({
          "userid": user._id,
          "companyname": companyname,
          "companydescription": companydescription,
          "logo": logo.path,
          "document": companyDoc.path,
          "status": "pending",
          "createdAt": new Date()
        });

        res.json({ "message": "Request sent successfully. Wait for admin approval" });
      }
    }
  }
});



//  
//  -------------------------------------created expo -----------------------------------------------------------
// saves the notification and sends the email

// Exhibitor creates an expo. Hall and booth are assigned later by the admin.
router.post("/addexpo", async (req, res) => {
  var data = req.body || {};
  var token = String(data.token || "").trim();
  var userid = String(data.userid || "").trim();

  jwt.verify(token, process.env.JWT_SECRET, async (err, decoded) => {
    if (err) {
      res.json({ "message": "Please login first", "reason": err.message });
    } else if (userid !== decoded.id) {
      res.json({ "message": "User id does not match the logged in user" });
    } else {
      try {
        var title = String(data.title || "").trim();
        var description = String(data.description || "").trim();
        var startDate = new Date(data.startDate);
        var endDate = new Date(data.endDate);
        var venue = String(data.venue || "").trim();
        var expoType = String(data.expoType || "").trim().toLowerCase();
        var currency = String(data.currency || "PKR").trim().toUpperCase();
        var amount = expoType === "paid" ? Number(data.amount) : 0;
      var totalSeats = Number(data.totalSeats);
        var user = await db.collection("users").findOne({ _id: new ObjectId(userid) });

        if (!user) {
          res.json({ "message": "No user was found" });
        } else if (user.role !== "exhibitor") {
          res.json({ "message": "Only an exhibitor can create an expo" });
        } else if (!title || !description) {
          res.json({ "message": "Title and Description required" });
        } else if (!data.startDate || !data.endDate || isNaN(startDate) || isNaN(endDate) || endDate < startDate) {
          res.json({ "message": "Invalid Dates" });
        } else if (expoType !== "free" && expoType !== "paid") {
          res.json({ "message": "Expo type must be free or paid" });
        } else if (expoType === "paid" && !(amount > 0)) {
          res.json({ "message": "Enter an amount greater than 0 for a paid expo" });
        } else if (!Number.isInteger(totalSeats) || totalSeats <= 0) {
          res.json({ "message": "Number of seats must be a whole number greater than 0" });
        } else {
          var check = await db.collection("expos").findOne({ "title": title });

          if (check) {
            res.json({ "message": "Expo Already Exist" });
          } else {
            var expo = {
              "title": title,
              "description": description,
              "theme": data.theme,
              "category": data.category,
              "venue": venue,
              "hallNumber": null,
              "boothNumber": null,
              "expoType": expoType,
              "amount": amount,
              "currency": currency,
              "totalSeats": totalSeats,
              "availableSeats": totalSeats,
              "seatStatus": "available",
              "startDate": startDate,
              "endDate": endDate,
              "status": "pending",
              "createdBy": { "userid": user._id },
              "createdAt": new Date()
            };

            await db.collection("expos").insertOne(expo);

            // 1. Save the in-app notification
            var message = "Your expo \"" + title + "\" (" + startDate.toDateString() + " to " + endDate.toDateString() + ") " +
              "has been created successfully and is waiting for admin approval. " +
              "The admin will assign your hall and booth number.";

            var notification = {
              "sendTo": "exhibitor",
              "userid": user._id,
              "exhibitionid": expo._id,
              "title": "Expo created - waiting for approval",
              "message": message,
              "isRead": false,
              "createdAt": new Date()
            };

            await db.collection("Notifications").insertOne(notification);

            // 2. Send the email
            var subject = "Your expo is created and waiting for admin approval";
            var html = "<p>Dear " + escapeHtml(user.name || user.email) + ",</p><p>" + escapeHtml(message) + "</p>";

            var emailError = null;

            try {
              if (!user.email) {
                throw new Error("This exhibitor has no email address saved");
              }

              console.log("Sending email to:", user.email);

              var info = await sendMailAsync(user.email, subject, html);

              console.log("Email sent:", info.response);
            } catch (error) {
              console.log("Email failed:", error.stack);
              emailError = error.message;
            }

            res.json({
              "message": "Expo sent for admin approval",
              "data": expo,
              "notification": notification,
              "emailSent": !emailError,
              "emailError": emailError,
              "sentTo": user.email
            });
          }
        }
      } catch (error) {
        console.log("Add expo failed:", error.message);
        res.json({ "message": "Could not create the expo", "reason": error.message });
      }
    }
  });
});

// Attendee registers and takes one seat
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
        var user = await db.collection("users").findOne({ _id: new ObjectId(decoded.id) });

        if (!user) {
          return res.json({ "message": "No user was found" });
        }
        if (user.status === "pending") {
          return res.json({ "message": "Please confirm your email first" });
        }
        if (user.role !== "attendee") {
          return res.json({ "message": "Only an attendee can register for an exhibition" });
        }

        var expo = await db.collection("expos").findOne({ _id: new ObjectId(exhibitionId) });

        if (!expo) {
          return res.json({ "message": "Exhibition was not found" });
        }
        if (expo.status !== "approved") {
          return res.json({ "message": "This exhibition is not approved yet" });
        }

        var old = await db.collection("Registrations").findOne({
          exhibitionid: expo._id,
          userid: user._id
        });

        if (old) {
          return res.json({ "message": "You have already registered" });
        }

        // Take one seat. The availableSeats > 0 filter stops overbooking.
        var seat = await db.collection("expos").updateOne(
          { _id: expo._id, availableSeats: { $gt: 0 } },
          [
            { $set: { availableSeats: { $subtract: ["$availableSeats", 1] } } },
            { $set: { seatStatus: { $cond: [{ $lte: ["$availableSeats", 0] }, "full", "available"] } } }
          ]
        );

        if (seat.modifiedCount === 0) {
          return res.json({ "message": "Expo seats are full", "seatStatus": "full", "availableSeats": 0 });
        }

        var updatedExpo = await db.collection("expos").findOne({ _id: expo._id });

        var result = await db.collection("Registrations").insertOne({
          "exhibitionid": expo._id,
          "userid": user._id,
          "registeredAt": new Date()
        }).catch(async (error) => {
          // saving failed, so give the seat back
          await db.collection("expos").updateOne(
            { _id: expo._id },
            { $inc: { availableSeats: 1 }, $set: { seatStatus: "available" } }
          );
          throw error;
        });

        var exhibitorText = (user.name || user.email) + " registered for " + expo.title;
        var attendeeText = "You have registered for " + expo.title + ".";

        // notification 1: for the exhibitor who created the expo
        // notification 2: for the attendee
        await db.collection("Notifications").insertMany([
          {
            "sendTo": "exhibitor",
            "exhibitorid": expo.createdBy && expo.createdBy.userid,
            "exhibitionid": expo._id,
            "registrationid": result.insertedId,
            "userid": user._id,
            "title": "New registration",
            "message": exhibitorText,
            "isRead": false,
            "createdAt": new Date()
          },
          {
            "sendTo": "attendee",
            "userid": user._id,
            "exhibitionid": expo._id,
            "registrationid": result.insertedId,
            "title": "Registration successful",
            "message": attendeeText,
            "isRead": false,
            "createdAt": new Date()
          }
        ]);

        res.json({
          "message": "Registered successfully",
          "registrationid": result.insertedId,
          "notification": attendeeText,
          "exhibition": {
            "id": expo._id,
            "name": expo.title,
            "date": expo.startDate,
            "payment": expo.expoType,
            "amount": expo.amount,
            "currency": expo.currency,
            "totalSeats": updatedExpo.totalSeats,
            "availableSeats": updatedExpo.availableSeats,
            "seatStatus": updatedExpo.seatStatus
          }
        });
      } catch (error) {
        console.log("Register exhibition failed:", error.message);
        res.json({ "message": "Could not register for the exhibition" });
      }
    });
  }
});




// ------------------------------- Update expo (only the exhibitor who created it) ------------------------------------------------
router.put("/updateexpo/:id", async (req, res) => {
  var id = req.params.id;
  var data = req.body || {};
  var token = String(data.token || "").trim();
  var userid = String(data.userid || "").trim();

  jwt.verify(token, process.env.JWT_SECRET, async (err, decoded) => {
    if (err) {
      res.json({ "message": "Please login first", "reason": err.message });
    } else if (userid !== decoded.id) {
      res.json({ "message": "User id does not match the logged in user" });
    } else if (!ObjectId.isValid(id)) {
      res.json({ "message": "Invalid expo id" });
    } else {
      var user = await db.collection("users").findOne({ _id: new ObjectId(userid) });
      var old = await db.collection("expos").findOne({ _id: new ObjectId(id) });

      if (!user || user.role !== "exhibitor") {
        res.json({ "message": "Only an exhibitor can update an expo" });
      } else if (!old) {
        res.json({ "message": "Expo not found" });
      } else if (String(old.createdBy && old.createdBy.userid) !== userid) {
        res.json({ "message": "You can only update your own expo" });
      } else {
        // every field must be sent again
        var title = String(data.title || "").trim();
        var description = String(data.description || "").trim();
        var theme = String(data.theme || "").trim();
        var category = String(data.category || "").trim();
        var startDate = new Date(data.startDate);
        var endDate = new Date(data.endDate);
        var venue = String(data.venue || "").trim();
        var boothNumber = String(data.boothNumber || "").trim();
        var expoType = String(data.expoType || "").trim().toLowerCase();
        var currency = String(data.currency || "PKR").trim().toUpperCase(); // PKR by default
        var amount = 0; // free expo

        if (expoType === "paid") {
          amount = Number(data.amount);
        }

        if (!title || !description || !theme || !category || !venue) {
          res.json({ "message": "Title, description, theme, category and venue are required" });
        } else if (!data.startDate || !data.endDate || isNaN(startDate) || isNaN(endDate) || endDate < startDate) {
          res.json({ "message": "Invalid Dates" });
        } else if (!boothNumber) {
          res.json({ "message": "Booth number is required" });
        } else if (expoType !== "free" && expoType !== "paid") {
          res.json({ "message": "Expo type must be free or paid" });
        } else if (expoType === "paid" && !(amount > 0)) {
          res.json({ "message": "Enter an amount greater than 0 for a paid expo" });
        } else {
          var sameTitle = await db.collection("expos").findOne({
            title: title,
            _id: { $ne: old._id }
          });

          // is this booth taken by another expo?
          var boothTaken = await db.collection("expos").findOne(
            { boothNumber: boothNumber, status: { $ne: "rejected" }, _id: { $ne: old._id } },
            { collation: { locale: "en", strength: 2 } }
          );

          if (sameTitle) {
            res.json({ "message": "Expo Already Exist" });
          } else if (boothTaken) {
            res.json({ "message": "Booth " + boothNumber + " is already taken. Choose another booth" });
          } else {
            var changes = {
              "title": title,
              "description": description,
              "theme": theme,
              "category": category,
              "venue": venue,
              "boothNumber": boothNumber,
              "expoType": expoType,
              "amount": amount,
              "currency": currency,
              "startDate": startDate,
              "endDate": endDate,
              "status": "pending", // admin must approve the changes again
              "updatedAt": new Date()
            };

            await db.collection("expos").updateOne({ _id: old._id }, { $set: changes });

            // 1. create the notification
            var text = "Your exhibition " + title + " has been updated and is waiting for admin approval.";
            var notification = {
              "sendTo": "exhibitor",
              "userid": user._id,
              "exhibitionid": old._id,
              "title": "Exhibition updated",
              "message": text,
              "isRead": false,
              "createdAt": new Date()
            };

            await db.collection("Notifications").insertOne(notification);

            // 2. send the email, then the response
            var message =
              "<p>Dear " + escapeHtml(user.name || user.email) + ",</p>" +
              "<p>" + escapeHtml(text) + "</p>" +
              "<p><b>Venue:</b> " + escapeHtml(venue) + "<br>" +
              "<b>Booth:</b> " + escapeHtml(boothNumber) + "<br>" +
              "<b>Start date:</b> " + startDate.toDateString() + "<br>" +
              "<b>End date:</b> " + endDate.toDateString() + "</p>";

            sendemail(user.email, "Your exhibition has been updated", message, (mailError) => {
              if (mailError) {
                console.log("Expo update email error:", mailError.message);
              }

              res.json({
                "message": "Expo updated and sent for admin approval",
                "emailSent": !mailError,
                "notification": notification,
                "data": { "_id": old._id, ...changes }
              });
            });
          }
        }
      }
    }
  });
});



// ---------------------------------------------- Exhibitor updates their own expo. --------------------------------------
router.put("/updateexpo/:id", (req, res) => {
  var data = req.body || {};
  var token = String(data.token || "").trim();
  var userid = String(data.userid || "").trim();
  var expoId = String(req.params.id || "").trim();

  var escapeHtml = (value) =>
    String(value).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  var sent = (field) => data[field] !== undefined && data[field] !== null && String(data[field]).trim() !== "";
  var fail = (message) => res.json({ "message": message });

  jwt.verify(token, process.env.JWT_SECRET, async (err, decoded) => {
    if (err) return res.json({ "message": "Please login first", "reason": err.message });
    if (userid !== decoded.id) return fail("User id does not match the logged in user");
    if (!ObjectId.isValid(expoId)) return fail("Invalid expo id");

    try {
      var user = await db.collection("users").findOne({ _id: new ObjectId(userid) });
      if (!user) return fail("No user was found");
      if (user.role !== "exhibitor") return fail("Only an exhibitor can update an expo");

      var expo = await db.collection("expos").findOne({ _id: new ObjectId(expoId) });
      if (!expo) return fail("Expo not found");
      if (String(expo.createdBy && expo.createdBy.userid) !== String(user._id)) {
        return fail("You can only update your own expo");
      }
      if (expo.status === "cancelled") return fail("A cancelled expo cannot be updated");

      var updates = {};
      var changes = [];
      var show = (value) =>
        value instanceof Date ? value.toDateString() : value === undefined || value === null || value === "" ? "-" : value;

      // records a field only if its value is really different
      var change = (field, label, value) => {
        var old = expo[field];
        var same = value instanceof Date
          ? new Date(old).getTime() === value.getTime()
          : String(old) === String(value);
        if (same) return;
        updates[field] = value;
        changes.push({ label: label, from: show(value instanceof Date ? new Date(old) : old), to: show(value) });
      };

      var labels = { title: "Title", description: "Description", theme: "Theme", category: "Category", venue: "Venue" };
      Object.keys(labels).forEach((field) => {
        if (sent(field)) change(field, labels[field], String(data[field]).trim());
      });

      // dates
      var startDate = sent("startDate") ? new Date(data.startDate) : new Date(expo.startDate);
      var endDate = sent("endDate") ? new Date(data.endDate) : new Date(expo.endDate);
      if (isNaN(startDate) || isNaN(endDate) || endDate < startDate) return fail("Invalid Dates");
      if (sent("startDate")) change("startDate", "Start date", startDate);
      if (sent("endDate")) change("endDate", "End date", endDate);

      // type, amount and currency
      var expoType = sent("expoType") ? String(data.expoType).trim().toLowerCase() : expo.expoType;
      if (expoType !== "free" && expoType !== "paid") return fail("Expo type must be free or paid");
      var amount = expoType === "paid" ? Number(sent("amount") ? data.amount : expo.amount) : 0;
      if (expoType === "paid" && !(amount > 0)) return fail("Enter an amount greater than 0 for a paid expo");
      change("expoType", "Expo type", expoType);
      change("amount", "Amount", amount);
      if (sent("currency")) change("currency", "Currency", String(data.currency).trim().toUpperCase());

      // seats
      if (sent("totalSeats")) {
        var totalSeats = Number(data.totalSeats);
        if (!Number.isInteger(totalSeats) || totalSeats <= 0) {
          return fail("Number of seats must be a whole number greater than 0");
        }
        var registered = await db.collection("Registrations").countDocuments({ exhibitionid: expo._id });
        if (totalSeats < registered) {
          return fail(registered + " people are already registered. Seats cannot be less than that");
        }
        change("totalSeats", "Total seats", totalSeats);
        if ("totalSeats" in updates) {
          updates.availableSeats = totalSeats - registered;
          updates.seatStatus = updates.availableSeats > 0 ? "available" : "full";
        }
      }

      if (changes.length === 0) return fail("Nothing was changed");

      if (updates.title) {
        var duplicate = await db.collection("expos").findOne({ title: updates.title, _id: { $ne: expo._id } });
        if (duplicate) return fail("Expo Already Exist");
      }

      updates.status = "pending"; // admin must approve the changes again
      updates.updatedAt = new Date();

      var filter = { _id: expo._id };
      // if someone registered in the meantime, do not overwrite the seat count
      if ("availableSeats" in updates) filter.availableSeats = expo.availableSeats;

      var saved = await db.collection("expos").updateOne(filter, { $set: updates });
      if (saved.matchedCount === 0) return fail("Seats changed while updating. Please try again");

      var title = updates.title || expo.title;
      var summary = changes.map((c) => c.label + ": " + c.from + " → " + c.to).join("; ");
      var message = "Your expo \"" + title + "\" has been updated and is waiting for admin approval. " + summary;

      // 1. Save the notification
      var notification = {
        "sendTo": "exhibitor",
        "userid": user._id,
        "exhibitionid": expo._id,
        "title": "Expo updated",
        "message": message,
        "isRead": false,
        "createdAt": new Date()
      };
      await db.collection("Notifications").insertOne(notification);

      // 2. Send the email with only the changed fields
      var rows = changes.map((c) =>
        "<tr><td><b>" + escapeHtml(c.label) + "</b></td><td>" + escapeHtml(c.from) +
        "</td><td>" + escapeHtml(c.to) + "</td></tr>").join("");

      var html = "<p>Dear " + escapeHtml(user.name || user.email) + ",</p>" +
        "<p>Your expo <b>" + escapeHtml(title) + "</b> has been updated and is waiting for admin approval.</p>" +
        "<table border='1' cellpadding='6' style='border-collapse:collapse;'>" +
        "<tr><th>Field</th><th>Old value</th><th>New value</th></tr>" + rows + "</table>";

      var subject = "Expo updated (" + changes.map((c) => c.label).join(", ") + "): " + title;

      sendemail(user.email, subject, html, (mailError) => {
        console.log(mailError ? "Email failed: " + mailError.message : "Email sent to " + user.email);

        res.json({
          "message": "Expo updated and sent for admin approval",
          "changes": changes,
          "notification": notification,
          "emailSent": !mailError,
          "emailError": mailError ? mailError.message : null
        });
      });
    } catch (error) {
      console.log("Update expo failed:", error.stack);
      res.json({ "message": "Could not update the expo", "reason": error.message });
    }
  });
});

//--------------------------------------- VIEW all exhibitions ----------------------------------------------------
router.get("/view-exhibitions", async (req, res) => {
  var body = req.body || {};
  var exhibitorname = String(body.exhibitorname || req.query.exhibitorname || "").trim();

  if (!exhibitorname) {
    res.json({ "message": "Enter the exhibitor name" });
  }
  else {
    // find an exhibitor with this name (ignores capital/small letters)
    var user = await db.collection("users").findOne(
      { name: exhibitorname, role: "exhibitor" },
      { collation: { locale: "en", strength: 2 } }
    );

    if (!user) {
      res.json({ "message": "No exhibitor was found with this name" });
    }
    else {
      var exhibitions = await db.collection("expos")
        .find({}, { projection: { userid: 0 } })
        .toArray();

      // arrange by date
      exhibitions.sort((a, b) => new Date(a.date) - new Date(b.date));

      res.json({
        "message": "Exhibitions found",
        "total": exhibitions.length,
        "exhibitions": exhibitions
      });
    }
  }
});



// --------------- View all registrations of one exhibition -------------------
router.get("/view-registrations/:exhibitionid", async (req, res) => {
  var exhibitionId = req.params.exhibitionid;

  if (!ObjectId.isValid(exhibitionId)) {
    res.json({ "message": "Invalid exhibition id" });
  }
  else {
    var exhibition = await db.collection("expos").findOne({ _id: new ObjectId(exhibitionId) });

    if (!exhibition) {
      res.json({ "message": "Exhibition was not found" });
    }
    else {
      var registrations = await db.collection("Registrations").aggregate([
        { $match: { exhibitionid: exhibition._id } },
        { $lookup: { from: "Users", localField: "userid", foreignField: "_id", as: "attendee" } },
        { $unwind: "$attendee" },
        {
          $project: {
            "_id": 1,
            "registeredAt": 1,
            "attendeeid": "$attendee._id",
            "attendeename": "$attendee.name",
            "attendeeemail": "$attendee.email"
          }
        }
      ]).toArray();

      if (registrations.length == 0) {
        res.json({ "message": "No attendee has registered yet", "registrations": [] });
      }
      else {
        res.json({
          "message": "Registrations found",
          "exhibitionname": exhibition.name,
          "total": registrations.length,
          "registrations": registrations
        });
      }
    }
  }
});


// -------------------------- Exhibitor removes an attendee from an expo --------------------------
// -------------------------- Exhibitor removes an attendee from an expo --------------------------
router.delete("/remove-attendee/:registrationid", (req, res) => {
  var body = req.body || {};
  var token = String(body.token || "").trim();
  var reason = String(body.reason || "").trim();
  var registrationId = req.params.registrationid;

  if (!token) {
    res.json({ "message": "Please login first" });
  } else if (!ObjectId.isValid(registrationId)) {
    res.json({ "message": "Invalid registration id" });
  } else {
    jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
      if (err) {
        res.json({ "message": "Please login first", "reason": err.message });
      } else {
        var exhibitorId = new ObjectId(decoded.id);

        // 1. find the registration
        db.collection("Registrations").findOne({ _id: new ObjectId(registrationId) }).then((registration) => {
          if (!registration) {
            res.json({ "message": "Registration not found" });
          } else {
            // 2. the expo must belong to the logged-in exhibitor
            db.collection("expos").findOne({
              _id: registration.exhibitionid,
              $or: [{ userid: exhibitorId }, { "createdBy.userid": exhibitorId }]
            }).then((exhibition) => {
              if (!exhibition) {
                res.json({ "message": "This registration is not in your exhibitions" });
              } else {
                // 3. find the attendee before the registration is deleted
                db.collection("users").findOne({ _id: registration.userid }).then((attendee) => {
                  // 4. remove the registration
                  db.collection("Registrations").deleteOne({ _id: registration._id }).then((result) => {
                    var text = "You have been removed from the exhibition " + exhibition.title +
                      (reason !== "" ? ". Reason: " + reason : "");

                    // 5. notification for the attendee
                    db.collection("Notifications").insertOne({
                      "sendTo": "attendee",
                      "userid": registration.userid,
                      "exhibitionid": exhibition._id,
                      "registrationid": registration._id,
                      "exhibitorid": exhibitorId,
                      "title": "Removed from exhibition",
                      "message": text,
                      "isRead": false,
                      "createdAt": new Date()
                    }).then(() => {
                      if (!attendee) {
                        res.json({
                          "message": "Attendee removed and notification created, but the attendee account was not found so no email was sent",
                          "removed": result.deletedCount,
                          "notification": text,
                          "emailSent": false
                        });
                      } else {
                        var subject = "You have been removed from the exhibition: " + exhibition.title;

                        var message =
                          "<p>Dear " + (attendee.name || attendee.email) + ",</p>" +
                          "<p>We regret to inform you that you have been " +
                          "<b style='color:red;'>REMOVED</b> from the exhibition <b>" + exhibition.title +
                          "</b> by the exhibitor. You are not allowed to attend this exhibition.</p>" +
                          (reason !== "" ? "<p><b>Reason:</b> " + reason + "</p>" : "") +
                          "<table cellpadding='6' style='border-collapse:collapse;'>" +
                            "<tr><td><b>Exhibition</b></td><td>" + exhibition.title + "</td></tr>" +
                            "<tr><td><b>Venue</b></td><td>" + (exhibition.venue || "-") + "</td></tr>" +
                            "<tr><td><b>Start date</b></td><td>" + new Date(exhibition.startDate).toDateString() + "</td></tr>" +
                            "<tr><td><b>End date</b></td><td>" + new Date(exhibition.endDate).toDateString() + "</td></tr>" +
                            "<tr><td><b>Registration No</b></td><td>" + registrationId + "</td></tr>" +
                            "<tr><td><b>Your registration status</b></td><td>removed</td></tr>" +
                          "</table>" +
                          "<p>Your ticket for this exhibition is no longer valid.</p>";

                        sendemail(attendee.email, subject, message, (mailError) => {
                          res.json({
                            "message": mailError
                              ? "Attendee removed and notification created, but the email could not be sent"
                              : "Attendee removed, notification created and email sent to " + attendee.email,
                            "removed": result.deletedCount,
                            "notification": text,
                            "emailSent": !mailError
                          });
                        });
                      }
                    });
                  });
                });
              }
            });
          }
        });
      }
    });
  }
});

// -------------------------- Exhibitor removes attendees / updates status --------------------------
router.put("/update-all-attendees/:exhibitionid", (req, res) => {
  var body = req.body || {};
  var token = String(body.token || "").trim();
  var newStatus = body.status;
  var exhibitionId = req.params.exhibitionid;
  var emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

  // one email or a list of emails
  var rawEmails = Array.isArray(body.emails) ? body.emails : (body.email ? [body.email] : []);
  var emails = rawEmails.map((e) => String(e).trim().toLowerCase()).filter((e) => e !== "");
  var removeMode = emails.length > 0;
  var invalidEmail = emails.find((e) => !emailPattern.test(e));

  if (!token) {
    res.json({ "message": "Please login first" });
  } else if (!ObjectId.isValid(exhibitionId)) {
    res.json({ "message": "Invalid exhibition id" });
  } else if (invalidEmail) {
    res.json({ "message": "Invalid email address: " + invalidEmail });
  } else if (!removeMode && newStatus != "pending" && newStatus != "approved" && newStatus != "cancelled") {
    res.json({ "message": "Status must be pending, approved or cancelled" });
  } else {
    jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
      if (err) {
        res.json({ "message": "Please login first", "reason": err.message });
      } else {
        var exhibitorId = new ObjectId(decoded.id);

        db.collection("users").findOne({ _id: exhibitorId }).then((user) => {
          if (!user || user.role != "exhibitor") {
            res.json({ "message": "Exhibitor was not found" });
          } else {
            db.collection("expos").findOne({
              _id: new ObjectId(exhibitionId),
              $or: [{ userid: exhibitorId }, { "createdBy.userid": exhibitorId }]
            }).then((exhibition) => {
              if (!exhibition) {
                res.json({ "message": "Exhibition was not found in your exhibitions" });
              } else if (!removeMode) {
                // ---------- status mode: update all attendees ----------
                db.collection("Registrations").updateMany(
                  { exhibitionid: exhibition._id },
                  { $set: { status: newStatus } }
                ).then((result) => {
                  res.json({ "message": "Attendees updated", "total": result.modifiedCount });
                });
              } else {
                // ---------- remove mode: remove the attendees with these emails ----------
                db.collection("users").find({ email: { $in: emails } }).toArray().then((attendees) => {
                  var foundEmails = attendees.map((a) => a.email);
                  var notFound = emails.filter((e) => foundEmails.indexOf(e) === -1);
                  var removeFilter = {
                    exhibitionid: exhibition._id,
                    userid: { $in: attendees.map((a) => a._id) },
                    status: { $ne: "removed" }
                  };

                  db.collection("Registrations").find(removeFilter).toArray().then((registrations) => {
                    if (registrations.length === 0) {
                      res.json({
                        "message": "No registration to remove for these emails",
                        "removed": 0,
                        "emailsSent": 0,
                        "notFound": notFound
                      });
                    } else {
                      db.collection("Registrations").updateMany(
                        removeFilter,
                        { $set: { status: "removed", removedAt: new Date() } }
                      ).then((result) => {
                        var removedIds = registrations.map((r) => String(r.userid));
                        var removedUsers = attendees.filter((a) => removedIds.indexOf(String(a._id)) !== -1);
                        var subject = "You have been removed from the exhibition: " + exhibition.title;

                        var sendings = removedUsers.map((attendee) => {
                          var message =
                            "<p>Dear " + (attendee.name || attendee.email) + ",</p>" +
                            "<p>We regret to inform you that you have been " +
                            "<b style='color:red;'>REMOVED</b> from the exhibition <b>" + exhibition.title +
                            "</b> by the exhibitor. You are not allowed to attend this exhibition.</p>" +
                            "<table cellpadding='6' style='border-collapse:collapse;'>" +
                              "<tr><td><b>Exhibition</b></td><td>" + exhibition.title + "</td></tr>" +
                              "<tr><td><b>Venue</b></td><td>" + (exhibition.venue || "-") + "</td></tr>" +
                              "<tr><td><b>Start date</b></td><td>" + new Date(exhibition.startDate).toDateString() + "</td></tr>" +
                              "<tr><td><b>End date</b></td><td>" + new Date(exhibition.endDate).toDateString() + "</td></tr>" +
                              "<tr><td><b>Your registration status</b></td><td>removed</td></tr>" +
                            "</table>" +
                            "<p>Your ticket for this exhibition is no longer valid.</p>";

                          // true when sent, false when failed, so one bad address does not stop the others
                          return new Promise((resolve) => {
                            sendemail(attendee.email, subject, message, (mailError) => {
                              resolve(!mailError);
                            });
                          });
                        });

                        Promise.all(sendings).then((sent) => {
                          var okCount = sent.filter((ok) => ok).length;

                          res.json({
                            "message": "Attendees removed and emailed",
                            "removed": result.modifiedCount,
                            "emailsSent": okCount,
                            "emailsFailed": sent.length - okCount,
                            "notFound": notFound
                          });
                        });
                      });
                    }
                  });
                });
              }
            });
          }
        });
      }
    });
  }
});

// ---------- Exhibitor approves or rejects a registration ----------
// ---------- Approve or reject a registration ----------

// ---------- Approve or reject a registration ----------
// ---------- Approve or reject a registration ----------
router.post(["/update-registration/:_id", "/update-registeration/:_id"], async (req, res) => {
  var body = req.body || {};
  var registrationId = String(req.params._id).trim(); // id from the URL
  var newStatus = String(body.status || "").trim().toLowerCase();
  var attendeeEmail = String(body.email || "").trim().toLowerCase(); // attendee email id

  if (!attendeeEmail || !newStatus) {
    res.json({ "message": "Attendee email and status are required" });
  } else if (!ObjectId.isValid(registrationId)) {
    res.json({ "message": "Invalid registration id" });
  } else if (newStatus !== "approved" && newStatus !== "rejected" && newStatus !== "cancelled") {
    res.json({ "message": "Status must be approved, rejected or cancelled" });
  } else {
    var registration = await db.collection("Registrations").findOne({
      _id: new ObjectId(registrationId)
    });

    if (!registration) {
      res.json({ "message": "Registration was not found" });
    } else if (registration.status && registration.status !== "pending" && registration.status !== newStatus) {
      res.json({ "message": "Registration is already " + registration.status });
    } else {
      var expo = await db.collection("expos").findOne({ _id: registration.exhibitionid });
      var attendee = await db.collection("users").findOne({ _id: registration.userid });

      if (!expo || !attendee) {
        res.json({ "message": "Exhibition or attendee was not found" });
      } else if (attendee.email !== attendeeEmail) {
        res.json({ "message": "This email does not match the attendee of this registration" });
      } else {
        var text = "Your registration for " + expo.title + " has been " + newStatus;

        // save only when the status really changes
        if (registration.status !== newStatus) {
          await db.collection("Registrations").updateOne(
            { _id: registration._id },
            { $set: { status: newStatus, reviewedAt: new Date() } }
          );

          await db.collection("Notifications").insertOne({
            "sendTo": "attendee",
            "userid": attendee._id,
            "email": attendeeEmail,
            "exhibitorid": expo.createdBy && expo.createdBy.userid,
            "exhibitionid": expo._id,
            "registrationid": registration._id,
            "title": "Registration " + newStatus,
            "message": text,
            "isRead": false,
            "createdAt": new Date()
          });
        }

        var message = "<p>Dear " + attendee.name + ",</p><p>" + text + ".</p>";

        if (newStatus === "approved") {
          message = message + "<p>You can now download your ticket.</p>";
        } else {
          message = message + "<p>Sorry, you cannot attend this exhibition.</p>";
        }

        console.log("Sending registration email to:", attendeeEmail);

        sendemail(attendeeEmail, "Your registration is " + newStatus, message, (err) => {
          if (err) {
            console.log("Registration status email error:", err.message);
          }

          res.json({
            "message": "Registration " + newStatus,
            "status": newStatus,
            "emailSent": !err,
            "sentTo": attendeeEmail,
            "emailError": err ? err.message : null,
            "notification": text
          });
        });
      }
    }
  }
});
 

//------------------------ SEND report to admin ------------------------
// -------------------------- Exhibitor sends a report and complaint to admin --------------------------
function escapeHtml(text) {
  return String(text).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

router.post("/send-report/:exhibitionid", (req, res) => {
  var body = req.body || {};
  var token = String(body.token || "").trim();
  var complaint = String(body.complaint || "").trim();
  var exhibitionId = req.params.exhibitionid;
  var emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

  // one email or a list of emails of the attendees the complaint is about
  var rawEmails = Array.isArray(body.emails) ? body.emails : (body.email ? [body.email] : []);
  var emails = rawEmails.map((e) => String(e).trim().toLowerCase()).filter((e) => e !== "");
  var invalidEmail = emails.find((e) => !emailPattern.test(e));

  if (!token) {
    res.json({ "message": "Please login first" });
  } else if (!ObjectId.isValid(exhibitionId)) {
    res.json({ "message": "Invalid exhibition id" });
  } else if (complaint === "") {
    res.json({ "message": "Enter the complaint" });
  } else if (invalidEmail) {
    res.json({ "message": "Invalid email address: " + invalidEmail });
  } else {
    jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
      if (err) {
        res.json({ "message": "Please login first", "reason": err.message });
      } else {
        var exhibitorId = new ObjectId(decoded.id);

        db.collection("users").findOne({ _id: exhibitorId }).then((user) => {
          if (!user || user.role != "exhibitor") {
            res.json({ "message": "Exhibitor was not found" });
          } else {
            db.collection("expos").findOne({
              _id: new ObjectId(exhibitionId),
              $or: [{ userid: exhibitorId }, { "createdBy.userid": exhibitorId }]
            }).then((exhibition) => {
              if (!exhibition) {
                res.json({ "message": "Exhibition was not found in your exhibitions" });
              } else {
                var list = db.collection("Registrations");

                Promise.all([
                  list.countDocuments({ exhibitionid: exhibition._id }),
                  list.countDocuments({ exhibitionid: exhibition._id, status: { $in: ["approved", "confirmed"] } }),
                  list.countDocuments({ exhibitionid: exhibition._id, status: { $in: ["cancelled", "rejected", "removed"] } }),
                  db.collection("users").find({ email: { $in: emails } }).toArray(),
                  db.collection("users").find({ role: "admin" }).toArray()
                ]).then((data) => {
                  var total = data[0];
                  var approved = data[1];
                  var cancelled = data[2];
                  var foundUsers = data[3];
                  var admins = data[4];
                  var pending = total - approved - cancelled;
                  var expectedAmount = approved * (Number(exhibition.amount) || 0);
                  var expoName = exhibition.title || exhibition.name;

                  // only attendees who are really registered for this expo
                  list.find({
                    exhibitionid: exhibition._id,
                    userid: { $in: foundUsers.map((u) => u._id) }
                  }).toArray().then((involvedRegs) => {
                    var involved = involvedRegs.map((reg) => {
                      var person = foundUsers.find((u) => String(u._id) === String(reg.userid));
                      return { reg: reg, user: person };
                    });
                    var involvedEmails = involved.map((i) => i.user.email);
                    var notFound = emails.filter((e) => involvedEmails.indexOf(e) === -1);

                    // 1. save the report
                    db.collection("Reports").insertOne({
                      "exhibitorid": user._id,
                      "exhibitionid": exhibition._id,
                      "exhibitionname": expoName,
                      "total": total,
                      "approved": approved,
                      "cancelled": cancelled,
                      "pending": pending,
                      "expectedAmount": expectedAmount,
                      "complaint": complaint,
                      "complaintAttendees": involved.map((i) => i.user._id),
                      "createdAt": new Date()
                    }).then((result) => {
                      var adminText = (user.name || user.email) + " sent a report for " + expoName +
                        ": " + total + " registered, " + approved + " approved, " + pending +
                        " pending, " + cancelled + " cancelled. Complaint: " + complaint;
                      var attendeeText = "A complaint has been reported to the admin regarding you for the exhibition " +
                        expoName + ". Complaint: " + complaint;

                      // 2. notifications: one for the admin, one for each attendee in the complaint
                      var notifications = [
                        {
                          "sendTo": "admin",
                          "exhibitorid": user._id,
                          "exhibitionid": exhibition._id,
                          "reportid": result.insertedId,
                          "title": "New report and complaint: " + expoName,
                          "message": adminText,
                          "isRead": false,
                          "createdAt": new Date()
                        }
                      ].concat(involved.map((i) => {
                        return {
                          "sendTo": "attendee",
                          "userid": i.user._id,
                          "exhibitionid": exhibition._id,
                          "registrationid": i.reg._id,
                          "reportid": result.insertedId,
                          "title": "Complaint reported",
                          "message": attendeeText,
                          "isRead": false,
                          "createdAt": new Date()
                        };
                      }));

                      db.collection("Notifications").insertMany(notifications).then(() => {
                        // 3. emails
                        var attendeeRows = involved.map((i) => {
                          return "<tr><td>" + escapeHtml(i.user.name || "-") + "</td><td>" +
                            escapeHtml(i.user.email) + "</td><td>" + escapeHtml(i.reg.status) + "</td></tr>";
                        }).join("");

                        var adminHtml =
                          "<p>Dear Admin,</p>" +
                          "<p>Exhibitor <b>" + escapeHtml(user.name || user.email) + "</b> has sent a report and a complaint for the exhibition <b>" +
                          escapeHtml(expoName) + "</b>. Please review it and take the necessary action.</p>" +
                          "<h3>Complaint</h3><p>" + escapeHtml(complaint) + "</p>" +
                          "<h3>Attendees involved</h3>" +
                          (involved.length > 0
                            ? "<table border='1' cellpadding='6' style='border-collapse:collapse;'>" +
                              "<tr><th>Name</th><th>Email</th><th>Registration status</th></tr>" + attendeeRows + "</table>"
                            : "<p>No specific attendee was named.</p>") +
                          "<h3>Report</h3>" +
                          "<table cellpadding='6' style='border-collapse:collapse;'>" +
                            "<tr><td><b>Exhibition</b></td><td>" + escapeHtml(expoName) + "</td></tr>" +
                            "<tr><td><b>Venue</b></td><td>" + escapeHtml(exhibition.venue || "-") + "</td></tr>" +
                            "<tr><td><b>Total registered</b></td><td>" + total + "</td></tr>" +
                            "<tr><td><b>Approved</b></td><td>" + approved + "</td></tr>" +
                            "<tr><td><b>Pending</b></td><td>" + pending + "</td></tr>" +
                            "<tr><td><b>Cancelled / removed</b></td><td>" + cancelled + "</td></tr>" +
                            "<tr><td><b>Expected amount</b></td><td>" + expectedAmount + "</td></tr>" +
                          "</table>";

                        // each promise resolves true when sent, false when failed
                        var adminSendings = admins.map((admin) => {
                          return new Promise((resolve) => {
                            sendemail(admin.email, "Report and complaint: " + expoName, adminHtml, (mailError) => {
                              resolve(!mailError);
                            });
                          });
                        });

                        var attendeeSendings = involved.map((i) => {
                          var html =
                            "<p>Dear " + escapeHtml(i.user.name || i.user.email) + ",</p>" +
                            "<p>A complaint has been reported to the admin regarding you for the exhibition <b>" +
                            escapeHtml(expoName) + "</b>.</p>" +
                            "<p><b>Complaint:</b> " + escapeHtml(complaint) + "</p>" +
                            "<p>The admin will review the complaint and take the necessary action. " +
                            "You may be contacted for more details.</p>";

                          return new Promise((resolve) => {
                            sendemail(i.user.email, "Complaint reported: " + expoName, html, (mailError) => {
                              resolve(!mailError);
                            });
                          });
                        });

                        Promise.all([Promise.all(adminSendings), Promise.all(attendeeSendings)]).then((sent) => {
                          var adminOk = sent[0].filter((ok) => ok).length;
                          var attendeeOk = sent[1].filter((ok) => ok).length;

                          res.json({
                            "message": "Report and complaint sent to admin",
                            "reportid": result.insertedId,
                            "notification": adminText,
                            "adminEmailsSent": adminOk,
                            "adminEmailsFailed": sent[0].length - adminOk,
                            "attendeesNotified": involved.length,
                            "attendeeEmailsSent": attendeeOk,
                            "attendeeEmailsFailed": sent[1].length - attendeeOk,
                            "notFound": notFound,
                            "report": {
                              "exhibition": expoName,
                              "total": total,
                              "approved": approved,
                              "pending": pending,
                              "cancelled": cancelled,
                              "expectedAmount": expectedAmount
                            }
                          });
                        });
                      });
                    });
                  });
                });
              }
            });
          }
        });
      }
    });
  }
});



// -------------------------- Exhibitor send messages to the admin --------------------------
router.post("/send-message/:exhibitionid", verifyToken, isExhibitor, async (req, res) => {
  var body = req.body || {};
  var exhibitionId = req.params.exhibitionid;
  var topic = String(body.topic || "exhibition").trim().toLowerCase();
  var subject = String(body.subject || "").trim();
  var text = String(body.message || "").trim();
  var registrationId = String(body.registrationId || "").trim();
  var error = "";

  if (!ObjectId.isValid(exhibitionId)) {
    error = "Invalid exhibition id";
  } else if (["exhibition", "registrations"].indexOf(topic) === -1) {
    error = "Topic must be exhibition or registrations";
  } else if (!text) {
    error = "Enter the message";
  } else if (text.length > 2000) {
    error = "Message is too long. Maximum is 2000 characters";
  } else if (subject.length > 120) {
    error = "Subject is too long. Maximum is 120 characters";
  } else if (registrationId && !ObjectId.isValid(registrationId)) {
    error = "Invalid registration id";
  }

  if (error) {
    res.json({ "message": error });
  } else {
    var db = await ConnectToDb();
    var exhibitorId = new ObjectId(req.user.id);

    // makes text safe to place inside HTML
    var escapeHtml = (value) => String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");

    // the exhibition must belong to this exhibitor
    var exhibition = await db.collection("expos").findOne({
      "_id": new ObjectId(exhibitionId),
      "$or": [{ "userid": exhibitorId }, { "createdBy.userid": exhibitorId }]
    });

    if (!exhibition) {
      res.json({ "message": "Exhibition was not found in your exhibitions" });
    } else {
      // optional: the message is about one registration of this exhibition
      var registration = null;
      var registeredUser = null;

      if (registrationId) {
        registration = await db.collection("Registrations").findOne({
          "_id": new ObjectId(registrationId),
          "exhibitionid": exhibition._id
        });
        if (registration) {
          registeredUser = await db.collection("users").findOne({ "_id": registration.userid });
        }
      }

      if (registrationId && !registration) {
        res.json({ "message": "Registration was not found in this exhibition" });
      } else {
        var admins = await db.collection("users").find({ "role": "admin" }).toArray();

        if (admins.length === 0) {
          res.json({ "message": "No admin was found to receive the message" });
        } else {
          var exhibitor = await db.collection("users").findOne({ "_id": exhibitorId });
          var exhibitorName = (exhibitor && (exhibitor.name || exhibitor.email)) || "Exhibitor";
          var expoName = exhibition.title || exhibition.name;
          var topicLabel = topic === "registrations" ? "Registrations" : "Exhibition";
          var finalSubject = subject || (topicLabel + ": " + expoName);

          // registration numbers are added only when the message is about registrations
          var stats = null;

          if (topic === "registrations") {
            var list = db.collection("Registrations");
            var counts = await Promise.all([
              list.countDocuments({ "exhibitionid": exhibition._id }),
              list.countDocuments({ "exhibitionid": exhibition._id, "status": { "$in": ["approved", "confirmed"] } }),
              list.countDocuments({ "exhibitionid": exhibition._id, "status": { "$in": ["cancelled", "rejected", "removed"] } })
            ]);

            stats = {
              "total": counts[0],
              "approved": counts[1],
              "cancelled": counts[2],
              "pending": counts[0] - counts[1] - counts[2],
              "expectedAmount": counts[1] * (Number(exhibition.amount) || 0)
            };
          }

          var now = new Date();

          // 1. save the message
          var saved = await db.collection("Messages").insertOne({
            "from": "exhibitor",
            "to": "admin",
            "exhibitorid": exhibitorId,
            "exhibitorName": exhibitorName,
            "exhibitionid": exhibition._id,
            "exhibitionName": expoName,
            "topic": topic,
            "registrationid": registration ? registration._id : null,
            "subject": finalSubject,
            "message": text,
            "stats": stats,
            "isRead": false,
            "createdAt": now
          });

          // 2. one notification for each admin
          var notificationText = exhibitorName + " sent a message about " +
            (topic === "registrations" ? "the registrations of " : "the exhibition ") + expoName + ": " + text;

          var notifications = admins.map((admin) => {
            return {
              "sendTo": "admin",
              "userid": admin._id,
              "exhibitorid": exhibitorId,
              "exhibitionid": exhibition._id,
              "registrationid": registration ? registration._id : null,
              "messageid": saved.insertedId,
              "type": "exhibitor_message",
              "title": "New message: " + finalSubject,
              "message": notificationText,
              "isRead": false,
              "createdAt": now
            };
          });

          await db.collection("Notifications").insertMany(notifications);

          // 3. email to each admin
          var statsHtml = stats
            ? "<h3>Registrations</h3>" +
              "<table cellpadding='6' style='border-collapse:collapse;'>" +
                "<tr><td><b>Total registered</b></td><td>" + stats.total + "</td></tr>" +
                "<tr><td><b>Approved</b></td><td>" + stats.approved + "</td></tr>" +
                "<tr><td><b>Pending</b></td><td>" + stats.pending + "</td></tr>" +
                "<tr><td><b>Cancelled / removed</b></td><td>" + stats.cancelled + "</td></tr>" +
                "<tr><td><b>Expected amount</b></td><td>" + stats.expectedAmount + "</td></tr>" +
              "</table>"
            : "";

          var registrationHtml = registration
            ? "<p><b>About the registration of:</b> " +
              escapeHtml((registeredUser && (registeredUser.name || registeredUser.email)) || registration.userName || "-") +
              " (status: " + escapeHtml(registration.status || "registered") + ")</p>"
            : "";

          var html =
            "<p>Dear Admin,</p>" +
            "<p>Exhibitor <b>" + escapeHtml(exhibitorName) + "</b> sent you a message about " +
            (topic === "registrations" ? "the registrations of" : "the exhibition") +
            " <b>" + escapeHtml(expoName) + "</b>.</p>" +
            "<h3>" + escapeHtml(finalSubject) + "</h3>" +
            "<p>" + escapeHtml(text) + "</p>" +
            registrationHtml +
            "<table cellpadding='6' style='border-collapse:collapse;'>" +
              "<tr><td><b>Exhibition</b></td><td>" + escapeHtml(expoName) + "</td></tr>" +
              "<tr><td><b>Venue</b></td><td>" + escapeHtml(exhibition.venue || "-") + "</td></tr>" +
            "</table>" +
            statsHtml;

          // each promise gives true when the email was sent, false when it failed
          var sendings = admins.map((admin) => {
            return new Promise((resolve) => {
              sendemail(admin.email, "Message from exhibitor: " + finalSubject, html, (mailError) => {
                if (mailError) {
                  console.log("Email to admin failed:", mailError.message);
                }
                resolve(!mailError);
              });
            });
          });

          var results = await Promise.all(sendings);
          var emailsSent = results.filter((ok) => ok).length;

          res.json({
            "message": "Message sent to admin",
            "messageid": saved.insertedId,
            "notification": notificationText,
            "adminsNotified": admins.length,
            "emailsSent": emailsSent,
            "emailsFailed": results.length - emailsSent,
            "data": {
              "exhibition": expoName,
              "topic": topic,
              "subject": finalSubject,
              "registrationid": registration ? registration._id : null,
              "stats": stats
            }
          });
        }
      }
    }
  }
});

module.exports = router;