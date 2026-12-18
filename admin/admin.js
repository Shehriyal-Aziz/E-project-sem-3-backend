var express = require("express");
var jwt = require("jsonwebtoken");
var bcrypt = require("bcryptjs");
var multer = require("multer");
var sendemail = require("../service/emailservice.js");
var verifyToken = require("../middleware/auth");
var { isAdmin } = require("../middleware/auth");
var PDFDocument = require("pdfkit");
var buildTicketPdf = require("../service/ticketpdf.js").buildTicketPdf;
var fs = require("fs");
var path = require("path");
var { MongoClient, ObjectId } = require("mongodb");
var router = express.Router();

// 2. database
var mongoserver = new MongoClient(process.env.MONGO_URL);
var db = mongoserver.db("Eproject");




// --------------------------- Admin: approve or reject a request also changes the role ------------------------
router.post("/exhibitors/:id/status", async (req, res) => {
  var id = req.params.id;
  var body = req.body || {};
  var token = body.token;
  var newStatus = String(body.status || "").trim().toLowerCase();

  if (!process.env.JWT_SECRET) {
    res.json({ "message": "Set JWT_SECRET in the .env file" });
  } else if (!token) {
    res.json({ "message": "Login first and send the token" });
  } else if (!ObjectId.isValid(id)) {
    res.json({ "message": "Invalid exhibitor request id" });
  } else if (newStatus !== "approved" && newStatus !== "rejected" && newStatus !== "pending") {
    res.json({ "message": "Status must be approved, rejected or pending" });
  } else {
    jwt.verify(token, process.env.JWT_SECRET, async (err, decoded) => {
      if (err && err.name === "TokenExpiredError") {
        res.json({ "message": "Token has expired. Login again" });
      } else if (err) {
        res.json({ "message": "Token is invalid. Login again" });
      } else if (decoded.role !== "admin") {
        res.json({ "message": "Only an admin can change the exhibitor status" });
      } else {
        var request = await db.collection("exhibitors").findOne({ _id: new ObjectId(id) });

        if (!request) {
          res.json({ "message": "Exhibitor request was not found" });
        } else if (request.status === newStatus) {
          res.json({ "message": "Status is already " + newStatus });
        } else {
          await db.collection("exhibitors").updateOne(
            { _id: request._id },
            { $set: { status: newStatus, updatedAt: new Date() } }
          );

          // approved = exhibitor, otherwise attendee (an admin is never changed)
          var newRole = newStatus === "approved" ? "exhibitor" : "attendee";

          await db.collection("users").updateOne(
            { _id: request.userid, role: { $ne: "admin" } },
            { $set: { role: newRole } }
          );

          res.json({
            "message": "Status updated successfully",
            "id": request._id,
            "status": newStatus,
            "role": newRole
          });
        }
      }
    });
  }
});






// ------------------------------ Admin views all users --------------------------------------
router.get("/getusers", (req, res) => {
  var token = String(req.headers.token || req.headers.authorization || "")
    .replace("Bearer ", "")
    .trim();

  jwt.verify(token, process.env.JWT_SECRET, async (err, decoded) => {
    if (err) {
      res.json({ "message": "Please login first", "reason": err.message });
    }
    else if (decoded.role !== "admin") {
      res.json({ "message": "Only an admin can view all users" });
    }
    else {
      // get attendees and exhibitors, without private fields
      var users = await db.collection("users")
        .find(
          { role: { $in: ["attendee", "exhibitor"] } },
          { projection: { password: 0, otp: 0, resetToken: 0, resetTokenExpiry: 0 } }
        )
        .toArray();

      // separate the two groups
      var attendees = users.filter((user) => user.role === "attendee");
      var exhibitors = users.filter((user) => user.role === "exhibitor");

      res.json({
        "total": users.length,
        "totalAttendees": attendees.length,
        "totalExhibitors": exhibitors.length,
        "attendees": attendees,
        "exhibitors": exhibitors
      });
    }
  });
});


// ------------------------------ Admin updates the users ---------------------------------------------
router.put("/updateuser/:id", (req, res) => {
  var id = req.params.id;
  var body = req.body || {};
  var name = String(body.name || "").trim();
  var email = String(body.email || "").trim();
  var role = String(body.role || "").trim().toLowerCase();
   var token = String(body.token).trim();

  jwt.verify(token, process.env.JWT_SECRET, async (err, decoded) => {
    if (err) {
      res.json({ "message": "Please login first", "reason": err.message });
    }
    else if (decoded.role !== "admin") {
      res.json({ "message": "Only an admin can update users" });
    }
    else if (!ObjectId.isValid(id)) {
      res.json({ "message": "Invalid user id" });
    }
    else if (!name && !email && !role) {
      res.json({ "message": "Enter a name, email or role to update" });
    }
    else if (name && !/^[A-Za-z ]+$/.test(name)) {
      res.json({ "message": "Name must contain alphabets only" });
    }
    else if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      res.json({ "message": "Invalid email address" });
    }
    else if (role && role !== "attendee" && role !== "exhibitor") {
      res.json({ "message": "Role must be attendee or exhibitor" });
    }
    else {
      var user = await db.collection("users").findOne({ _id: new ObjectId(id) });

      var other = null;
      if (email) {
        other = await db.collection("users").findOne(
          { email: email, _id: { $ne: new ObjectId(id) } },
          { collation: { locale: "en", strength: 2 } }
        );
      }

      if (!user) {
        res.json({ "message": "User not found" });
      }
      else if (user.role !== "attendee" && user.role !== "exhibitor") {
        res.json({ "message": "Only attendees and exhibitors can be updated" });
      }
      else if (other) {
        res.json({ "message": "Email is already used by another user" });
      }
      else {
        var changes = {
          "name": name || user.name,
          "email": email || user.email,
          "role": role || user.role,
          "updatedAt": new Date()
        };

        // list only what really changed
        var changed = [];
        if (changes.name !== user.name) changed.push("name is now " + changes.name);
        if (changes.email !== user.email) changed.push("email is now " + changes.email);
        if (changes.role !== user.role) changed.push("role is now " + changes.role);

        if (changed.length === 0) {
          res.json({ "message": "No changes were made" });
        }
        else {
          await db.collection("users").updateOne({ _id: user._id }, { $set: changes });

          // 1. save the notification
          var text = "Your account was updated by the admin: your " + changed.join(", your ") + ".";
          var notification = {
            "sendTo": changes.role,
            "userid": user._id,
            "title": "Account updated",
            "message": text,
            "isRead": false,
            "createdAt": new Date()
          };

          await db.collection("Notifications").insertOne(notification);

          // 2. send the email (to the old address too if it changed)
          var recipients = changes.email === user.email ? changes.email : [changes.email, user.email];

          // names are letters only, but an older name is escaped to be safe
          var safeName = String(changes.name || "User").replace(/</g, "&lt;");
          var safeText = text.replace(/</g, "&lt;");
          var message = "<p>Dear " + safeName + ",</p><p>" + safeText + "</p>";

          sendemail(recipients, "Your account has been updated", message, (mailError) => {
            if (mailError) {
              console.log("User update email error:", mailError.message);
            }

            res.json({
              "message": "User updated successfully",
              "data": { "_id": user._id, ...changes },
              "notification": notification,
              "emailSent": !mailError
            });
          });
        }
      }
    }
  });
});



// --------------------------- Admin deletes a user ---------------------------------------------
router.delete('/deleteusers/:id', async (req, res) => {
  var id = req.params.id;
  var token = String(req.headers.token || req.headers.authorization || "")
    .replace("Bearer ", "")
    .trim();
  var reason = String(req.body?.reason || "").trim();

  jwt.verify(token, process.env.JWT_SECRET, async (err, decoded) => {
    if (err || !ObjectId.isValid(decoded.id)) {
      res.json({ success: false, message: 'Invalid or missing token' });
    } else {
      var users = db.collection('users');
      var admin = await users.findOne({ _id: new ObjectId(decoded.id), role: 'admin' });

      if (!admin) {
        res.json({ success: false, message: 'Only admin can delete users' });
      } else if (!ObjectId.isValid(id)) {
        res.json({ success: false, message: 'Invalid user ID' });
      } else if (!reason) {
        res.json({ success: false, message: 'Please give a reason for deletion' });
      } else {
        var user = await users.findOne({
          _id: new ObjectId(id),
          role: { $in: ['attendee', 'exhibitor'] },
        });

        if (!user) {
          res.json({ success: false, message: 'Attendee or exhibitor not found' });
        } else {
          await users.deleteOne({ _id: user._id });

          await db.collection('notifications').insertOne({
            recipient: admin._id,
            title: `${user.role} deleted`,
            message: `${user.name} (${user.email}) was deleted. Reason: ${reason}`,
            reason: reason,
            isRead: false,
            createdAt: new Date(),
          });

          var emailSent = await transporter
            .sendMail({
              from: process.env.EMAIL_USER,
              to: user.email,
              subject: `Your ${user.role} account has been deleted`,
              text: `Dear ${user.name},

Your ${user.role} account has been deleted by the admin.

Reason: ${reason}

If you believe this is a mistake, please reply to this email.

Regards,
Expo Management Team`,
            })
            .then(() => true)
            .catch(() => false);

          res.json({
            success: true,
            message: `${user.role} deleted successfully`,
            reason: reason,
            emailSent: emailSent,
          });
        }
      }
    }
  });
});








// -------------------------------- Admin views one expo ---------------------------------------------
router.get('/getexpo/:id', async (req, res) => {

    var id = req.params.id;

    var data = await db.collection('expos').findOne({
        "_id": new ObjectId(id)
    });

    if (data) {
        res.json({
            "data": data
        });
    }
    else {
        res.json({
            "message": "Expo Not Found"
        });
    }

});



// ------------------------------ Admin gets all expos --------------------------------
router.get("/getexpos", (req, res) => {
  // read the token from the "token" header or the Bearer Token
  var token = String(req.headers.token || req.headers.authorization || "")
    .replace("Bearer ", "")
    .trim();

  jwt.verify(token, process.env.JWT_SECRET, async (err, decoded) => {
    if (err) {
      res.json({ "message": "Please login first", "reason": err.message });
    }
    else if (decoded.role !== "admin") {
      res.json({ "message": "Only an admin can view all expos" });
    }
    else {
      // 1. get all expos, newest first
      var expos = await db.collection("expos").find({}).sort({ createdAt: -1 }).toArray();

      // 2. add the exhibitor's details to each expo (without the password)
      for (var expo of expos) {
        expo.exhibitor = await db.collection("users").findOne(
          { _id: expo.createdBy && expo.createdBy.userid },
          { projection: { name: 1, email: 1, role: 1 } }
        );
      }

      res.json({ "total": expos.length, "data": expos });
    }
  });
});


// -------------------------- Admin: change expo status and notify exhibitor ------------------
router.post("/expos/:id/status", async (req, res) => {
  var id = req.params.id;
  var data = req.body || {};
  var token = String(data.token || "").trim();
  var email = String(data.email || "").trim().toLowerCase();
  var status = String(data.status || "").trim().toLowerCase();
  var reason = String(data.reason || "").trim();
  var decoded;

  var escapeHtml = (value) =>
    String(value).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

  if (!token) return res.json({ message: "Please login first", reason: "Token is missing" });

  try {
    decoded = jwt.verify(token, process.env.JWT_SECRET);
  } catch (err) {
    return res.json({ message: "Please login first", reason: err.message });
  }

  if (!ObjectId.isValid(id)) return res.json({ message: "Invalid expo id" });
  if (!email) return res.json({ message: "Enter the exhibitor email" });
  if (!["approved", "rejected", "cancelled"].includes(status)) {
    return res.json({ message: "Status must be approved, rejected or cancelled" });
  }

  try {
    var admin = await db.collection("users").findOne({ _id: new ObjectId(decoded.id) });
    if (!admin || admin.role !== "admin") return res.json({ message: "Only an admin can change the status" });

    var expo = await db.collection("expos").findOne({ _id: new ObjectId(id) });
    if (!expo) return res.json({ message: "Expo not found" });

    var exhibitor = await db.collection("users").findOne({ _id: expo.createdBy && expo.createdBy.userid });
    if (!exhibitor) return res.json({ message: "Exhibitor was not found" });
    if (String(exhibitor.email).toLowerCase() !== email) {
      return res.json({ message: "This email does not match the exhibitor of this expo" });
    }

    var text = "Your expo " + expo.title + " has been " + status + "." +
      (reason ? " Message from admin: " + reason : "");
    var html = "<p>Dear " + escapeHtml(exhibitor.name || exhibitor.email) + ",</p><p>" + escapeHtml(text) + "</p>";

    await db.collection("expos").updateOne(
      { _id: expo._id },
      { $set: { status: status, reviewedAt: new Date() } }
    );

    var notification = {
      sendTo: "exhibitor",
      userid: exhibitor._id,
      email: exhibitor.email,
      exhibitionid: expo._id,
      title: "Expo " + status,
      message: text,
      isRead: false,
      createdAt: new Date()
    };
    await db.collection("Notifications").insertOne(notification);

    sendemail(exhibitor.email, "Your expo has been " + status, html, (mailError) => {
      console.log(mailError ? "Email failed: " + mailError.message : "Email sent to " + exhibitor.email);

      res.json({
        message: "Expo " + status,
        notification: notification,
        emailSent: !mailError,
        emailError: mailError ? mailError.message : null
      });
    });
  } catch (error) {
    console.log("Status change failed:", error.stack);
    res.json({ message: "Could not change the status", reason: error.message });
  }
});

// ------------------------------- Admin updates the expo ---------------------------------------------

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

      // NEW: know who is making the update
      var isAdmin = !!user && user.role === "admin";
      var isExhibitor = !!user && user.role === "exhibitor";

      // CHANGED: admins are allowed too
      if (!isAdmin && !isExhibitor) {
        res.json({ "message": "Only an exhibitor or admin can update an expo" });
      } else if (!old) {
        res.json({ "message": "Expo not found" });
      } else if (!isAdmin && String(old.createdBy && old.createdBy.userid) !== userid) {
        // CHANGED: ownership check applies to exhibitors only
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
              "updatedAt": new Date()
            };

            // CHANGED: only an exhibitor's edit needs admin approval again.
            // An admin's edit keeps the current status.
            if (!isAdmin) {
              changes.status = "pending";
            } else {
              changes.updatedBy = { "userid": user._id, "role": "admin" }; // NEW: audit trail
            }

            await db.collection("expos").updateOne({ _id: old._id }, { $set: changes });

            // NEW: the notification and email go to the expo's owner (the exhibitor),
            // not to the admin who made the change
            var owner = user;
            if (isAdmin) {
              var ownerId = old.createdBy && old.createdBy.userid;
              owner = ownerId && ObjectId.isValid(String(ownerId))
                ? await db.collection("users").findOne({ _id: new ObjectId(String(ownerId)) })
                : null;
            }

            var finalStatus = changes.status || old.status;
            var responseMessage = isAdmin
              ? "Expo updated by admin"
              : "Expo updated and sent for admin approval";

            if (!owner) {
              // owner account no longer exists, nobody to notify
              return res.json({
                "message": responseMessage,
                "emailSent": false,
                "data": { ...old, ...changes, "status": finalStatus }
              });
            }

            // 1. create the notification
            // CHANGED: text depends on who updated
            var text = isAdmin
              ? "Your exhibition " + title + " has been updated by the admin."
              : "Your exhibition " + title + " has been updated and is waiting for admin approval.";

            var notification = {
              "sendTo": "exhibitor",
              "userid": owner._id,
              "exhibitionid": old._id,
              "title": "Exhibition updated",
              "message": text,
              "isRead": false,
              "createdAt": new Date()
            };

            await db.collection("Notifications").insertOne(notification);

            // 2. send the email, then the response
            var message =
              "<p>Dear " + escapeHtml(owner.name || owner.email) + ",</p>" +
              "<p>" + escapeHtml(text) + "</p>" +
              "<p><b>Venue:</b> " + escapeHtml(venue) + "<br>" +
              "<b>Booth:</b> " + escapeHtml(boothNumber) + "<br>" +
              "<b>Start date:</b> " + startDate.toDateString() + "<br>" +
              "<b>End date:</b> " + endDate.toDateString() + "</p>";

            sendemail(owner.email, "Your exhibition has been updated", message, (mailError) => {
              if (mailError) {
                console.log("Expo update email error:", mailError.message);
              }

              res.json({
                "message": responseMessage,
                "emailSent": !mailError,
                "notification": notification,
                "data": { ...old, ...changes, "status": finalStatus }
              });
            });
          }
        }
      }
    }
  });
});



// ------------------------------- Admin deletes the expo ---------------------------------------------
router.delete('/deleteexpo/:id', async (req, res) => {

    var id = req.params.id;

    var check = await db.collection('expos').findOne({
        "_id": new ObjectId(id)
    });

    if (check) {

        var exhibitors = await db.collection('exhibitors').countDocuments({
            "expo": new ObjectId(id)
        });

        var registrations = await db.collection('expo_registrations').countDocuments({
            "expo": new ObjectId(id)
        });

        if (exhibitors > 0 || registrations > 0) {

            return res.json({
                "message": "Expo has exhibitors or registrations. Cancel it instead."
            });

        }

        await db.collection('booths').deleteMany({
            "expo": new ObjectId(id)
        });

        await db.collection('sessions').deleteMany({
            "expo": new ObjectId(id)
        });

        await db.collection('expos').deleteOne({
            "_id": new ObjectId(id)
        });

        res.json({
            "message": "Expo Deleted"
        });

    }
    else {

        res.json({
            "message": "Expo Not Found"
        });

    }

});

// ------------------------------- Admin adds a booth ---------------------------------------------



// Admin assigns (or changes) the hall and booth of an expo.

// Admin assigns (or changes) the hall and booth of an expo.
// Admin assigns (or changes) the hall and booth of an expo.
// makes text safe to place inside HTML
var escapeHtml = (value) => String(value)
  .replace(/&/g, "&amp;")
  .replace(/</g, "&lt;")
  .replace(/>/g, "&gt;")
  .replace(/"/g, "&quot;")
  .replace(/'/g, "&#39;");

// sends one email and always answers { sent, error }, it never throws
var sendMailAsync = function (to, subject, html) {
  return new Promise(function (resolve) {
    sendemail(to, subject, html, function (mailError) {
      if (mailError) {
        console.log("Email failed:", mailError.message);
      }
      resolve({ "sent": !mailError, "error": mailError ? mailError.message : null });
    });
  });
};

// notifies the exhibitor of the expo AND the admin who made the change (notification + email for each)
var notifyBoothChange = async function (db, expo, boothId, type, title, lines, reason, admin) {
  var now = new Date();
  var expoName = expo ? (expo.title || expo.name) : "the expo";
  var reasonText = reason ? " Reason: " + reason : "";
  var listHtml = "<ul>" + lines.map(function (line) { return "<li>" + escapeHtml(line) + "</li>"; }).join("") + "</ul>";
  var reasonHtml = reason ? "<p><b>Reason:</b> " + escapeHtml(reason) + "</p>" : "";

  var exhibitor = null;
  if (expo && expo.createdBy) {
    exhibitor = await db.collection("users").findOne({ "_id": expo.createdBy.userid });
  }

  var notifications = [];
  var mails = [];

  // 1. exhibitor
  if (exhibitor) {
    notifications.push({
      "sendTo": "exhibitor",
      "userid": exhibitor._id,
      "exhibitionid": expo._id,
      "boothId": boothId,
      "type": type,
      "title": title,
      "message": "Your expo \"" + expoName + "\": " + lines.join("; ") + "." + reasonText,
      "isRead": false,
      "createdAt": now
    });

    mails.push({
      "who": "exhibitor",
      "to": exhibitor.email,
      "subject": title,
      "html":
        "<p>Dear " + escapeHtml(exhibitor.name || exhibitor.email) + ",</p>" +
        "<p>" + escapeHtml(title) + " for your expo <b>" + escapeHtml(expoName) + "</b>:</p>" +
        listHtml + reasonHtml
    });
  }

  // 2. admin who made the change
  notifications.push({
    "sendTo": "admin",
    "userid": new ObjectId(admin.id),
    "exhibitionid": expo ? expo._id : null,
    "boothId": boothId,
    "type": type,
    "title": title + " (done by you)",
    "message": "You changed the booth of \"" + expoName + "\": " + lines.join("; ") + "." + reasonText +
      (exhibitor ? " Exhibitor: " + (exhibitor.name || exhibitor.email) + "." : " The exhibitor was not found."),
    "isRead": false,
    "createdAt": now
  });

  mails.push({
    "who": "admin",
    "to": admin.email,
    "subject": title + ": " + expoName,
    "html":
      "<p>Dear " + escapeHtml(admin.name || admin.email) + ",</p>" +
      "<p>You made this change to the booth of <b>" + escapeHtml(expoName) + "</b>" +
      (exhibitor ? " (exhibitor: " + escapeHtml(exhibitor.name || exhibitor.email) + ")" : "") + ":</p>" +
      listHtml + reasonHtml +
      "<p>" + (exhibitor ? "The exhibitor has been notified by email." : "The exhibitor was not found, so no email was sent to them.") + "</p>"
  });

  // save the notifications, then send the emails at the same time
  var saved = await db.collection("Notifications").insertMany(notifications);
  notifications.forEach(function (n, i) { n["_id"] = saved.insertedIds[i]; });

  var results = await Promise.all(mails.map(function (m) { return sendMailAsync(m.to, m.subject, m.html); }));

  var out = {
    "exhibitor": { "notification": null, "emailSent": false, "emailError": "Exhibitor was not found", "sentTo": null },
    "admin": { "notification": null, "emailSent": false, "emailError": null, "sentTo": null }
  };

  mails.forEach(function (m, i) {
    var note = notifications.find(function (n) { return n.sendTo === m.who; });
    out[m.who] = { "notification": note, "emailSent": results[i].sent, "emailError": results[i].error, "sentTo": m.to };
  });

  return out;
};

// adds the expo, the exhibitor and the assigning admin to a booth, for the view routes
var addBoothDetails = async function (db, booth) {
  var expo = await db.collection("expos").findOne(
    { "_id": booth.expoId },
    { "projection": { "title": 1, "status": 1, "createdBy": 1 } }
  );

  booth["expoTitle"] = expo ? expo.title : (booth.expoTitle || null);
  booth["expoStatus"] = expo ? expo.status : (booth.expoStatus || null);
  booth["exhibitor"] = null;
  booth["assignedByAdmin"] = null;

  if (expo && expo.createdBy) {
    booth["exhibitor"] = await db.collection("users").findOne(
      { "_id": expo.createdBy.userid },
      { "projection": { "name": 1, "email": 1 } }
    );
  }

  if (booth.assignedBy) {
    booth["assignedByAdmin"] = await db.collection("users").findOne(
      { "_id": booth.assignedBy },
      { "projection": { "name": 1, "email": 1 } }
    );
  }

  return booth;
};

// reads the exhibitor of an expo (name and email only)
var getExpoOwner = async function (db, expo) {
  if (!expo || !expo.createdBy) {
    return null;
  }
  return await db.collection("users").findOne(
    { "_id": expo.createdBy.userid },
    { "projection": { "name": 1, "email": 1 } }
  );
};

// ============================================================================
// 1. ASSIGN A BOOTH
// POST /admin/assignbooth   body: { expoId, hallNumber, boothNumber, venue (optional) }
// ============================================================================
router.post("/assignbooth", verifyToken, isAdmin, async (req, res) => {
  var data = req.body || {};
  var expoId = String(data.expoId || "").trim();
  var hallNumber = String(data.hallNumber || "").trim();
  var boothNumber = String(data.boothNumber || "").trim();
  var venue = String(data.venue || "").trim();
  var error = "";

  if (!ObjectId.isValid(expoId)) {
    error = "Invalid expo id";
  } else if (!hallNumber || !boothNumber) {
    error = "Hall number and booth number are required";
  } else if (boothNumber.length > 30 || hallNumber.length > 60 || venue.length > 120) {
    error = "A value is too long";
  }

  if (error) {
    res.json({ "message": error });
  } else {
    var db = await ConnectToDb();
    var expo = await db.collection("expos").findOne({ "_id": new ObjectId(expoId) });

    if (!expo) {
      res.json({ "message": "Expo not found" });
    } else if (expo.status === "rejected") {
      res.json({ "message": "Cannot assign a booth to a rejected expo" });
    } else {
      // a booth number must not repeat in any hall (ignores upper/lower case)
      var boothTaken = await db.collection("expos").findOne(
        {
          "_id": { "$ne": expo._id },
          "boothNumber": boothNumber,
          "status": { "$ne": "rejected" }
        },
        { "collation": { "locale": "en", "strength": 2 } }
      );

      // keep the current venue if the admin does not send a new one
      venue = venue || String(expo.venue || "").trim();

      if (boothTaken) {
        res.json({ "message": "Booth " + boothNumber + " is already taken. Choose another booth" });
      } else if (!venue) {
        res.json({ "message": "Venue is required" });
      } else {
        // "updated" if a hall or booth was already there
        var action = expo.hallNumber || expo.boothNumber ? "updated" : "assigned";

        // the text for the notification and the emails: only what changed when it is an update
        var lines = [];

        if (action === "assigned") {
          lines.push("Venue: " + venue);
          lines.push("Hall: " + hallNumber);
          lines.push("Booth: " + boothNumber);
        } else {
          if (venue !== expo.venue) {
            lines.push("Venue changed from " + (expo.venue || "-") + " to " + venue);
          }
          if (hallNumber !== expo.hallNumber) {
            lines.push("Hall changed from " + (expo.hallNumber || "-") + " to " + hallNumber);
          }
          if (boothNumber !== expo.boothNumber) {
            lines.push("Booth changed from " + (expo.boothNumber || "-") + " to " + boothNumber);
          }
        }

        if (lines.length === 0) {
          res.json({ "message": "No changes were made" });
        } else {
          var now = new Date();
          var adminId = new ObjectId(req.user.id);
          var boothOwner = await getExpoOwner(db, expo);

          // 1. save venue, hall and booth on the expo
          var changes = {
            "venue": venue,
            "hallNumber": hallNumber,
            "boothNumber": boothNumber,
            "boothAssignedBy": adminId,
            "boothAssignedAt": now
          };

          await db.collection("expos").updateOne({ "_id": expo._id }, { "$set": changes });

          // 2. save the booth with the same data as the expo (one booth record per expo, created or updated)
          await db.collection("booths").updateOne(
            { "expoId": expo._id },
            {
              "$set": {
                "boothNumber": boothNumber,
                "venue": venue,
                "hallNumber": hallNumber,

                // the same dates and details as the expo
                "expoTitle": expo.title || expo.name || null,
                "startDate": expo.startDate || null,
                "endDate": expo.endDate || null,
                "timeSlot": expo.timeSlot || null,
                "expoStatus": expo.status || null,

                // the exhibitor of the expo
                "exhibitorId": boothOwner ? boothOwner._id : null,
                "exhibitorName": boothOwner ? (boothOwner.name || null) : null,
                "exhibitorEmail": boothOwner ? boothOwner.email : null,

                "assignedBy": adminId,
                "updatedAt": now
              },
              "$setOnInsert": {
                "expoId": expo._id,
                "createdAt": now
              }
            },
            { "upsert": true }
          );

          var booth = await db.collection("booths").findOne({ "expoId": expo._id });

          // 3. notification and email for the exhibitor and for the admin
          var title = "Venue, hall and booth " + action;
          var type = action === "updated" ? "booth_updated" : "booth_added";
          var result = await notifyBoothChange(db, expo, booth._id, type, title, lines, "", req.user);

          res.json({
            "message": "Venue, hall and booth " + action,
            "changes": lines,
            "data": Object.assign({}, expo, changes),
            "booth": booth,
            "exhibitor": result.exhibitor,
            "admin": result.admin
          });
        }
      }
    }
  }
});

// ============================================================================
// 2. VIEW ALL BOOTHS
// GET /admin/booths                 all booths
// GET /admin/booths?expoId=...      booths of one expo
// GET /admin/booths?search=B-12     search booth, hall, venue, expo or exhibitor
// ============================================================================
router.get("/booths", verifyToken, isAdmin, async (req, res) => {
  var expoId = String(req.query.expoId || "").trim();
  var search = String(req.query.search || "").trim().toLowerCase();

  if (expoId && !ObjectId.isValid(expoId)) {
    res.json({ "message": "Invalid expo id" });
  } else {
    var filter = {};

    if (expoId) {
      filter["expoId"] = new ObjectId(expoId);
    }

    var db = await ConnectToDb();

    var booths = await db.collection("booths")
      .find(filter)
      .sort({ "updatedAt": -1, "createdAt": -1 })
      .toArray();

    for (var booth of booths) {
      await addBoothDetails(db, booth);
    }

    if (search) {
      booths = booths.filter(function (b) {
        var text = [
          b.boothNumber,
          b.hallNumber,
          b.venue,
          b.expoTitle,
          b.exhibitor && b.exhibitor.name,
          b.exhibitor && b.exhibitor.email
        ].join(" ").toLowerCase();

        return text.indexOf(search) !== -1;
      });
    }

    res.json({
      "message": "success",
      "total": booths.length,
      "data": booths
    });
  }
});

// ============================================================================
// 3. VIEW ONE BOOTH
// GET /admin/booths/:id
// ============================================================================
router.get("/booths/:id", verifyToken, isAdmin, async (req, res) => {
  var boothId = req.params.id;

  if (!ObjectId.isValid(boothId)) {
    res.json({ "message": "Invalid booth id" });
  } else {
    var db = await ConnectToDb();
    var booth = await db.collection("booths").findOne({ "_id": new ObjectId(boothId) });

    if (!booth) {
      res.json({ "message": "Booth not found" });
    } else {
      await addBoothDetails(db, booth);

      res.json({
        "message": "success",
        "data": booth
      });
    }
  }
});

// ============================================================================
// 4. UPDATE A BOOTH (notification and email list only what changed)
// PUT /admin/update-booth/:id   send at least one of boothNumber, venue, hallNumber
// ============================================================================
router.put("/update-booth/:id", verifyToken, isAdmin, async (req, res) => {
  var boothId = req.params.id;
  var body = req.body || {};
  var boothNumber = String(body.boothNumber || "").trim();
  var venue = String(body.venue || "").trim();
  var hallNumber = String(body.hallNumber || "").trim();
  var error = "";

  if (!ObjectId.isValid(boothId)) {
    error = "Invalid booth id";
  } else if (!boothNumber && !venue && !hallNumber) {
    error = "Send at least one of boothNumber, venue or hallNumber";
  } else if (boothNumber.length > 30 || hallNumber.length > 60 || venue.length > 120) {
    error = "A value is too long";
  }

  if (error) {
    res.json({ "message": error });
  } else {
    var db = await ConnectToDb();
    var booth = await db.collection("booths").findOne({ "_id": new ObjectId(boothId) });

    if (!booth) {
      res.json({ "message": "Booth not found" });
    } else {
      var expo = await db.collection("expos").findOne({ "_id": booth.expoId });

      // find only what really changed
      var fields = {};
      var lines = [];

      if (boothNumber && boothNumber !== booth.boothNumber) {
        fields["boothNumber"] = boothNumber;
        lines.push("Booth number changed from " + booth.boothNumber + " to " + boothNumber);
      }
      if (hallNumber && hallNumber !== booth.hallNumber) {
        fields["hallNumber"] = hallNumber;
        lines.push("Hall changed from " + booth.hallNumber + " to " + hallNumber);
      }
      if (venue && venue !== booth.venue) {
        fields["venue"] = venue;
        lines.push("Venue changed from " + booth.venue + " to " + venue);
      }

      if (lines.length === 0) {
        res.json({ "message": "No changes were made" });
      } else {
        // a booth number must not be used by another expo (same rule as /assignbooth)
        var taken = null;

        if (fields["boothNumber"]) {
          taken = await db.collection("expos").findOne(
            {
              "_id": { "$ne": booth.expoId },
              "boothNumber": fields["boothNumber"],
              "status": { "$ne": "rejected" }
            },
            { "collation": { "locale": "en", "strength": 2 } }
          );
        }

        if (taken) {
          res.json({ "message": "Booth " + fields["boothNumber"] + " is already taken. Choose another booth" });
        } else {
          var now = new Date();
          var adminId = new ObjectId(req.user.id);

          // 1. update the booth
          var boothChanges = Object.assign({}, fields, { "assignedBy": adminId, "updatedAt": now });
          await db.collection("booths").updateOne({ "_id": booth._id }, { "$set": boothChanges });

          // 2. keep the expo in step with the booth
          var expoChanges = Object.assign({}, fields, { "boothAssignedBy": adminId, "boothAssignedAt": now });
          await db.collection("expos").updateOne({ "_id": booth.expoId }, { "$set": expoChanges });

          var updatedBooth = await db.collection("booths").findOne({ "_id": booth._id });

          // 3. notification and email for the exhibitor and for the admin
          var result = await notifyBoothChange(db, expo, booth._id, "booth_updated", "Booth updated", lines, "", req.user);

          res.json({
            "message": "Booth updated successfully",
            "changes": lines,
            "data": updatedBooth,
            "exhibitor": result.exhibitor,
            "admin": result.admin
          });
        }
      }
    }
  }
});

// ============================================================================
// 5. DELETE A BOOTH (notification and email)
// DELETE /admin/delete-booth/:id   optional body: { "reason": "..." }
// ============================================================================
router.delete("/delete-booth/:id", verifyToken, isAdmin, async (req, res) => {
  var boothId = req.params.id;
  var reason = String((req.body && req.body.reason) || "").trim();

  if (!ObjectId.isValid(boothId)) {
    res.json({ "message": "Invalid booth id" });
  } else if (reason.length > 300) {
    res.json({ "message": "Reason is too long. Maximum is 300 characters" });
  } else {
    var db = await ConnectToDb();
    var booth = await db.collection("booths").findOne({ "_id": new ObjectId(boothId) });

    if (!booth) {
      res.json({ "message": "Booth not found" });
    } else {
      var expo = await db.collection("expos").findOne({ "_id": booth.expoId });

      // 1. delete the booth
      await db.collection("booths").deleteOne({ "_id": booth._id });

      // 2. the expo has no booth any more (the venue stays, it belongs to the expo)
      await db.collection("expos").updateOne(
        { "_id": booth.expoId },
        { "$unset": { "hallNumber": "", "boothNumber": "", "boothAssignedBy": "", "boothAssignedAt": "" } }
      );

      // 3. notification and email for the exhibitor and for the admin
      var lines = [
        "Booth " + booth.boothNumber + " in " + booth.hallNumber + " at " + booth.venue + " has been removed"
      ];
      var result = await notifyBoothChange(db, expo, booth._id, "booth_deleted", "Booth deleted", lines, reason, req.user);

      res.json({
        "message": "Booth deleted successfully",
        "data": {
          "_id": booth._id,
          "boothNumber": booth.boothNumber,
          "hallNumber": booth.hallNumber,
          "venue": booth.venue
        },
        "exhibitor": result.exhibitor,
        "admin": result.admin
      });
    }
  }
});

// ============================================================================
// 6. SYNC OLD BOOTHS (run once, then you can delete this route)
// POST /admin/sync-booths   fills the dates and exhibitor into booths saved before
// ============================================================================
router.post("/sync-booths", verifyToken, isAdmin, async (req, res) => {
  var db = await ConnectToDb();
  var booths = await db.collection("booths").find({}).toArray();
  var updated = 0;

  for (var booth of booths) {
    var expo = await db.collection("expos").findOne({ "_id": booth.expoId });

    if (expo) {
      var owner = await getExpoOwner(db, expo);

      await db.collection("booths").updateOne(
        { "_id": booth._id },
        {
          "$set": {
            "expoTitle": expo.title || expo.name || null,
            "startDate": expo.startDate || null,
            "endDate": expo.endDate || null,
            "timeSlot": expo.timeSlot || null,
            "expoStatus": expo.status || null,
            "exhibitorId": owner ? owner._id : null,
            "exhibitorName": owner ? (owner.name || null) : null,
            "exhibitorEmail": owner ? owner.email : null
          }
        }
      );
      updated++;
    }
  }

  res.json({ "message": "success", "booths": booths.length, "updated": updated });
});

  
//-------------------------------------------------------once it has been done why again and again ASSIGN BOOTH. i cant get your point of view -------------------------------------------------------------
// router.put('/assignbooth/:id', async (req, res) => {

//     var id = req.params.id;
//     var data = req.body;

//     var booth = await db.collection('booths').findOne({
//         "_id": new ObjectId(id)
//     });

//     if (!booth) {
//         return res.json({ "message": "Booth Not Found" });
//     }

//     var exhibitor = await db.collection('exhibitors').findOne({
//         "_id": new ObjectId(data.exhibitorId)
//     });

//     if (!exhibitor) {
//         return res.json({ "message": "Exhibitor Not Found" });
//     }

//     if (exhibitor.status !== 'approved') {
//         return res.json({ "message": "Exhibitor Not Approved" });
//     }

//     if (String(exhibitor.expo) !== String(booth.expo)) {
//         return res.json({ "message": "Different Expo" });
//     }

//     if (exhibitor.booth) {
//         return res.json({ "message": "Exhibitor Already Has A Booth" });
//     }

//     if (!['available', 'reserved'].includes(booth.status) || booth.exhibitor) {
//         return res.json({ "message": "Booth Not Available" });
//     }

//     var update = await db.collection('booths').updateOne(
//         { "_id": new ObjectId(id) },
//         {
//             $set: {
//                 "status": "assigned",
//                 "exhibitor": exhibitor._id,
//                 "assignedAt": new Date()
//             }
//         }
//     );

//     await db.collection('exhibitors').updateOne(
//         { "_id": exhibitor._id },
//         {
//             $set: {
//                 "booth": booth._id
//             }
//         }
//     );
//     res.json({
//         "message": "Booth Assigned Successfully"
//     });

// });

// router.get('/getapplications', async (req, res) => {

//     var data = await db.collection('exhibitors').find().toArray();

//     res.json({
//         "total": data.length,
//         "data": data
//     });

// });

// router.get('/getapplication/:id', async (req, res) => {

//     var id = req.params.id;

//     var exhibitor = await db.collection('exhibitors').findOne({
//         "_id": new ObjectId(id)
//     });

//     if (exhibitor) {

//         var user = await db.collection('users').findOne({
//             "_id": exhibitor.user
//         });

//         var expo = await db.collection('expos').findOne({
//             "_id": exhibitor.expo
//         });

//         var booth = null;

//         if (exhibitor.booth) {
//             booth = await db.collection('booths').findOne({
//                 "_id": exhibitor.booth
//             });
//         }

//         res.json({
//             "exhibitor": exhibitor,
//             "user": user,
//             "expo": expo,
//             "booth": booth
//         });

//     }
//     else {
//         res.json({
//             "message": "Application Not Found"
//         });
//     }

// });

// router.put('/approveapplication/:id', async (req, res) => {

//     var id = req.params.id;

//     var exhibitor = await db.collection('exhibitors').findOne({
//         "_id": new ObjectId(id)
//     });

//     if (exhibitor) {

//         if (exhibitor.status !== 'pending') {
//             return res.json({
//                 "message": "Application Already Reviewed"
//             });
//         }

//         var update = await db.collection('exhibitors').updateOne(
//             {
//                 "_id": new ObjectId(id),
//                 "status": "pending"
//             },
//             {
//                 $set: {
//                     "status": "approved",
//                     "reviewedBy": req.user._id,
//                     "reviewedAt": new Date()
//                 }
//             }
//         );

//         if (update.modifiedCount > 0) {

            

//             res.json({
//                 "message": "Application Approved"
//             });

//         }
//         else {
//             res.json({
//                 "message": "Application Already Reviewed"
//             });
//         }

//     }
//     else {
//         res.json({
//             "message": "Exhibitor Not Found"
//         });
//     }

// });

// router.put('/rejectapplication/:id', async (req, res) => {

//     var id = req.params.id;
//     var data = req.body;

//     var reason = data.reason;

//     if (!reason || reason.trim().length < 5) {
//         return res.json({
//             "message": "Rejection Reason Required (Minimum 5 Characters)"
//         });
//     }

//     var exhibitor = await db.collection('exhibitors').findOne({
//         "_id": new ObjectId(id)
//     });

//     if (exhibitor) {

//         if (exhibitor.status !== 'pending') {
//             return res.json({
//                 "message": "Application Already Reviewed"
//             });
//         }

//         var update = await db.collection('exhibitors').updateOne(
//             {
//                 "_id": new ObjectId(id),
//                 "status": "pending"
//             },
//             {
//                 $set: {
//                     "status": "rejected",
//                     "rejectionReason": reason,
//                     "reviewedBy": req.user._id,
//                     "reviewedAt": new Date()
//                 }
//             }
//         );

//         if (update.modifiedCount > 0) {

            

//             res.json({
//                 "message": "Application Rejected"
//             });

//         }
//         else {
//             res.json({
//                 "message": "Application Already Reviewed"
//             });
//         }

//     }
//     else {
//         res.json({
//             "message": "Exhibitor Not Found"
//         });
//     }

// }); cant understand the code above, this thing has already been done in the above code, why again and again, please explain the reason for this.

// router.post('/addpresenter', async (req, res) => {
//     var data = req.body;

//     var name = data.name;
//     var designation = data.designation;
//     var company = data.company;
//     var bio = data.bio;
//     var photo = data.photo;
//     var email = data.email;

//     var check = await db.collection('presenters').findOne({
//         email: email
//     });

//     if (check) {
//         res.json({ message: "Presenter already exists" });
//     }
//     else {
//         var result = await db.collection('presenters').insertOne({
//             name: name,
//             designation: designation,
//             company: company,
//             bio: bio,
//             photo: photo,
//             email: email
//         });

//         res.json(result);
//     }
// });

// router.get('/getpresenters', async (req, res) => {
//     var data = await db.collection('presenters').find().toArray();

//     res.json(data);
// });

// router.put('/updatepresenter/:id', async (req, res) => {
//     var id = req.params.id;
//     var data = req.body;

//     if (!ObjectId.isValid(id)) {
//         return res.json({ message: "Invalid ID" });
//     }

//     var check = await db.collection('presenters').findOne({
//         _id: new ObjectId(id)
//     });

//     if (check) {
//         var update = await db.collection('presenters').updateOne(
//             { _id: new ObjectId(id) },
//             {
//                 $set: {
//                     name: data.name || check.name,
//                     designation: data.designation || check.designation,
//                     company: data.company || check.company,
//                     bio: data.bio || check.bio,
//                     photo: data.photo || check.photo,
//                     email: data.email || check.email
//                 }
//             }
//         );

//         res.json({ message: "Presenter updated" });
//     }
//     else {
//         res.json({ message: "Presenter not found" });
//     }
// });

// router.delete('/deletepresenter/:id', async (req, res) => {
//     var id = req.params.id;

//     if (!ObjectId.isValid(id)) {
//         return res.json({ message: "Invalid ID" });
//     }

//     var check = await db.collection('presenters').findOne({
//         _id: new ObjectId(id)
//     });

//     if (check) {
//         var session = await db.collection('sessions').findOne({
//             presenters: new ObjectId(id)
//         });

//         if (session) {
//             res.json({ message: "Presenter is used in sessions" });
//         }
//         else {
//             await db.collection('presenters').deleteOne({
//                 _id: new ObjectId(id)
//             });

//             res.json({ message: "Presenter deleted" });
//         }
//     }
//     else {
//         res.json({ message: "Presenter not found" });
//     }
// });

// router.post('/addsession/:expoId', async (req, res) => {
//     var expoId = req.params.expoId;
//     var data = req.body;

//     if (!ObjectId.isValid(expoId)) {
//         return res.json({ message: "Invalid Expo ID" });
//     }

//     var expo = await db.collection('expos').findOne({
//         _id: new ObjectId(expoId)
//     });

//     if (!expo) {
//         return res.json({ message: "Expo not found" });
//     }

//     if (!data.title || !data.startTime || !data.endTime) {
//         return res.json({ message: "Title, Start Time and End Time required" });
//     }

//     if (new Date(data.endTime) <= new Date(data.startTime)) {
//         return res.json({ message: "End time must be after start time" });
//     }

//     var result = await db.collection('sessions').insertOne({
//         title: data.title,
//         topic: data.topic,
//         description: data.description,
//         type: data.type || "seminar",
//         presenters: data.presenters || [],
//         hall: data.hall,
//         startTime: new Date(data.startTime),
//         endTime: new Date(data.endTime),
//         capacity: data.capacity,
//         status: data.status || "scheduled",
//         expo: expo._id,
//         registeredCount: 0,
//         createdAt: new Date()
//     });

//     res.json({ message: "Session added", result });
// });

// router.get('/getsessions/:expoId', async (req, res) => {
//     var expoId = req.params.expoId;

//     if (!ObjectId.isValid(expoId)) {
//         return res.json({ "message": "Invalid Expo ID" });
//     }

//     var expo = await db.collection('expos').findOne({
//         _id: new ObjectId(expoId)
//     });

//     if (!expo) {
//         return res.json({ "message": "Expo not found" });
//     }

//     var data = await db.collection('sessions').find({
//         expo: expo._id
//     }).sort({ startTime: 1 }).toArray();

//     res.json(data);
// });

// router.delete('/deletesession/:id', async (req, res) => {
//     var id = req.params.id;

//     if (!ObjectId.isValid(id)) {
//         return res.json({ "message": "Invalid ID" });
//     }

//     var check = await db.collection('sessions').findOne({
//         _id: new ObjectId(id)
//     });

//     if (!check) {
//         return res.json({ "message": "Session not found" });
//     }

//     var registration = await db.collection('expo_registrations').findOne({
//         session: new ObjectId(id)
//     });

//     if (registration) {
//         return res.json({
//             "message": "Session has registrations. Cancel it instead."
//         });
//     }

//     await db.collection('sessions').deleteOne({
//         _id: new ObjectId(id)
//     });

//     res.json({ "message": "Session deleted" });
// });


router.get('/overview', async (req, res) => {

    var users = await db.collection('users').countDocuments();
    var exhibitors = await db.collection('exhibitors').countDocuments();
    var booths = await db.collection('booths').countDocuments();
    var expos = await db.collection('expos').countDocuments();
    var sessions = await db.collection('sessions').countDocuments();
    var registrations = await db.collection('expo_registrations').countDocuments();
    var feedback = await db.collection('feedbacks').countDocuments({
        status: 'pending'
    });

    res.json({
        users,
        exhibitors,
        booths,
        expos,
        sessions,
        registrations,
        pendingFeedback: feedback
    });
});

router.get('/attendees', async (req, res) => {

    var data = await db.collection('expo_registrations').find().toArray();

    var total = data.length;
    var registered = 0;
    var cancelled = 0;
    var attended = 0;
    var bookmarked = 0;

    data.forEach((item) => {
        if (item.status == 'registered') registered++;
        if (item.status == 'cancelled') cancelled++;
        if (item.checkedIn == true) attended++;
        if (item.bookmarked == true) bookmarked++;
    });

    res.json({
        total,
        registered,
        cancelled,
        attended,
        bookmarked
    });
});

// router.get('/booths', async (req, res) => {

//     var data = await db.collection('booths').find().toArray();

//     var total = data.length;
//     var assigned = 0;
//     var available = 0;
//     var revenue = 0;

//     data.forEach((item) => {
//         if (item.status == 'assigned') {
//             assigned++;
//             revenue += item.price || 0;
//         }

//         if (item.status == 'available') {
//             available++;
//         }
//     });

//     var occupancyRate = total
//         ? Math.round((assigned / total) * 100)
//         : 0;

//     res.json({
//         total,
//         assigned,
//         available,
//         occupancyRate,
//         revenue
//     });
// }); already done above, why again and again, please explain the reason for this.

// router.get('/sessions', async (req, res) => {

//     var data = await db.collection('expo_registrations').aggregate([
//         {
//             $match: {
//                 session: { $ne: null },
//                 status: { $ne: 'cancelled' }
//             }
//         },
//         {
//             $group: {
//                 _id: '$session',
//                 registrations: { $sum: 1 },
//                 attended: {
//                     $sum: {
//                         $cond: ['$checkedIn', 1, 0]
//                     }
//                 },
//                 bookmarks: {
//                     $sum: {
//                         $cond: ['$bookmarked', 1, 0]
//                     }
//                 }
//             }
//         },
//         { $sort: { registrations: -1 } },
//         { $limit: 10 },
//         {
//             $lookup: {
//                 from: 'sessions',
//                 localField: '_id',
//                 foreignField: '_id',
//                 as: 'session'
//             }
//         },
//         { $unwind: '$session' },
//         {
//             $project: {
//                 _id: 0,
//                 title: '$session.title',
//                 type: '$session.type',
//                 registrations: 1,
//                 attended: 1,
//                 bookmarks: 1
//             }
//         }
//     ]).toArray();

//     res.json({
//         count: data.length,
//         data
//     });
// }); literly imposible to understand the code above, why again and again, please explain the reason for this.

router.get('/getmessages', async (req, res) => {

    var data = await db.collection('messages').find({
        receiver: req.user._id
    }).sort({ createdAt: -1 }).toArray();

    res.json(data);
});

router.post('/replymessage/:exhibitorId', async (req, res) => {

    var id = req.params.exhibitorId;
    var data = req.body;

    if (!ObjectId.isValid(id)) {
        return res.json({ message: "Invalid ID" });
    }

    var exhibitor = await db.collection('exhibitors').findOne({
        _id: new ObjectId(id)
    });

    if (!exhibitor) {
        return res.json({ message: "Exhibitor not found" });
    }

    var message = {
        sender: req.user._id,
        receiver: exhibitor.user,
        subject: data.subject,
        content: data.content,
        isRead: false,
        createdAt: new Date()
    };

    await db.collection('messages').insertOne(message);

    res.json({ message: "Reply sent" });
});




// Admin downloads a PDF report for the last 1 month or 6 months


// Builds one PDF from a title and a list of sections: { heading, lines }


// Keep your existing imports (express, router, jwt, ObjectId, db, PDFDocument, sendemail) above this.

var formatDate = (value) =>
  value && !isNaN(new Date(value).getTime()) ? new Date(value).toDateString() : "-";

// yyyy-mm-dd, which Excel reads as a real date
var csvDate = (value) =>
  value && !isNaN(new Date(value).getTime()) ? new Date(value).toISOString().slice(0, 10) : "";

var csvCell = (value) => {
  var text = String(value === undefined || value === null ? "" : value);
  // stops user-entered text from running as an Excel formula
  if (typeof value === "string" && /^[=+\-@\t\r]/.test(text)) text = "'" + text;
  return '"' + text.replace(/"/g, '""') + '"';
};

// the BOM (\uFEFF) makes Excel read UTF-8 correctly
var buildCsv = (headers, rows) =>
  Buffer.from(
    "\uFEFF" + [headers, ...rows].map((row) => row.map(csvCell).join(",")).join("\r\n"),
    "utf8"
  );

// sections: [{ heading, records: [text, text, ...] }]
var buildAdminPdf = (sections) =>
  new Promise((resolve, reject) => {
    var doc = new PDFDocument({ size: "A4", margin: 50 });
    var chunks = [];
    doc.on("data", (chunk) => chunks.push(chunk));
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);

    doc.font("Helvetica-Bold").fontSize(20).text("Admin Report", { align: "center" });
    doc.font("Helvetica").fontSize(10).text("Date: " + new Date().toDateString(), { align: "center" });

    sections.forEach((section) => {
      doc.moveDown().font("Helvetica-Bold").fontSize(14)
        .text(section.heading + " (" + section.records.length + ")");
      doc.font("Helvetica").fontSize(10);
      if (!section.records.length) doc.text("No records.");
      section.records.forEach((record, i) => doc.moveDown(0.3).text(i + 1 + ". " + record));
    });

    doc.end();
  });

router.post("/admin-report", express.json(), async (req, res) => {
  var step = "starting";

  try {
    step = "checking the setup";
    console.log(step);
    if (typeof sendemail !== "function") throw new Error("emailservice.js does not export a function");
    if (!process.env.JWT_SECRET) throw new Error("JWT_SECRET is not set");

    step = "reading the token";
    console.log(step);
    var token = String((req.body && req.body.token) || req.headers.authorization || "")
      .trim()
      .replace(/^Bearer\s+/i, "")
      .replace(/^"|"$/g, "");
    if (!token) throw new Error("Token not received. Check the JSON body and app.use(express.json())");

    step = "verifying the token";
    console.log(step);
    var decoded = jwt.verify(token, process.env.JWT_SECRET);

    step = "finding the admin";
    console.log(step);
    var adminId = decoded.id || decoded._id || decoded.userId;
    if (!adminId || !ObjectId.isValid(adminId)) throw new Error("The token has no valid user id");

    var admin = await db.collection("users").findOne({ _id: new ObjectId(adminId) });
    if (!admin) throw new Error("No user found with id " + adminId);
    if (admin.role !== "admin") throw new Error("This user's role is " + admin.role + ", not admin");

    step = "reading the data";
    console.log(step);

    // passwords are never loaded
    var users = await db.collection("users")
      .find({}, { projection: { name: 1, email: 1, role: 1 } })
      .sort({ name: 1 })
      .toArray();
    var expos = await db.collection("expos").find({}).sort({ startDate: 1 }).toArray();
    var registrations = await db.collection("Registrations").find({}).toArray();

    // check this collection name and the field names below against your database
    var notifications = await db.collection("notifications").find({}).sort({ createdAt: -1 }).toArray();

    var usersById = new Map(users.map((u) => [String(u._id), u]));
    var exposById = new Map(expos.map((e) => [String(e._id), e]));

    var notificationRows = notifications.map((n) => {
      var userId = n.userid || n.userId;
      var user = usersById.get(String(userId)) || {};
      return {
        title: n.title || "",
        message: n.message || "",
        name: userId ? user.name || "Unknown user" : "",
        email: user.email || "",
        status: (n.isRead || n.read) ? "Read" : "Unread",
        createdAt: n.createdAt
      };
    });

    var sections = [
      {
        heading: "Users",
        records: users.map((u) =>
          (u.name || "-") + " | " + (u.email || "-") + " | " + (u.role || "-"))
      },
      {
        heading: "Expos",
        records: expos.map((e) =>
          (e.title || "-") +
          "\nDescription: " + (e.description || "-") +
          "\nVenue: " + (e.venue || "-") + " | Booth: " + (e.boothNumber || "-") +
          "\nDates: " + formatDate(e.startDate) + " to " + formatDate(e.endDate) +
          "\nPrice: " + (e.expoType === "paid" ? e.currency + " " + e.amount : "Free") +
          " | Status: " + (e.status || "-"))
      },
      {
        heading: "Registrations",
        records: registrations.map((r) =>
          ((usersById.get(String(r.userid)) || {}).name || "Unknown user") + " | " +
          ((usersById.get(String(r.userid)) || {}).email || "-") +
          "\nExpo: " + ((exposById.get(String(r.exhibitionid)) || {}).title || "Unknown expo") +
          "\nRegistration No: " + r._id + " | Date: " + formatDate(r.createdAt))
      },
      {
        heading: "Notifications",
        records: notificationRows.map((n) =>
          (n.title || "-") +
          "\nMessage: " + (n.message || "-") +
          "\nTo: " + (n.name || "-") + " | " + (n.email || "-") +
          "\nStatus: " + n.status + " | Date: " + formatDate(n.createdAt))
      }
    ];

    step = "creating the PDF";
    console.log(step);
    var pdf = await buildAdminPdf(sections);

    step = "creating the CSV files";
    console.log(step);

    var usersCsv = buildCsv(
      ["Name", "Email", "Role"],
      users.map((u) => [u.name, u.email, u.role])
    );

    var exposCsv = buildCsv(
      ["Title", "Description", "Venue", "Booth", "Start Date", "End Date", "Type", "Currency", "Amount", "Status"],
      expos.map((e) => {
        var paid = e.expoType === "paid";
        return [
          e.title, e.description, e.venue, e.boothNumber,
          csvDate(e.startDate), csvDate(e.endDate),
          paid ? "Paid" : "Free", paid ? e.currency : "", paid ? e.amount : 0,
          e.status
        ];
      })
    );

    var registrationsCsv = buildCsv(
      ["Registration No", "Name", "Email", "Expo", "Date"],
      registrations.map((r) => {
        var user = usersById.get(String(r.userid)) || {};
        var expo = exposById.get(String(r.exhibitionid)) || {};
        return [
          String(r._id), user.name || "Unknown user", user.email,
          expo.title || "Unknown expo", csvDate(r.createdAt)
        ];
      })
    );

    var notificationsCsv = buildCsv(
      ["Title", "Message", "Name", "Email", "Status", "Date"],
      notificationRows.map((n) => [n.title, n.message, n.name, n.email, n.status, csvDate(n.createdAt)])
    );

    var message =
      "<p>Dear Admin,</p>" +
      "<p>The report is attached as a PDF and as CSV files that open in Excel.</p>" +
      "<p>Users: " + users.length + "<br>Expos: " + expos.length +
      "<br>Registrations: " + registrations.length +
      "<br>Notifications: " + notifications.length + "</p>";

    var csvType = "text/csv; charset=utf-8";
    var attachments = [
      { filename: "admin-report.pdf", content: pdf, contentType: "application/pdf" },
      { filename: "users.csv", content: usersCsv, contentType: csvType },
      { filename: "expos.csv", content: exposCsv, contentType: csvType },
      { filename: "registrations.csv", content: registrationsCsv, contentType: csvType },
      { filename: "notifications.csv", content: notificationsCsv, contentType: csvType }
    ];

    step = "sending the email";
    console.log(step);

    await new Promise((resolve, reject) => {
      var timer = setTimeout(() => reject(new Error("sendemail never called its callback (30 seconds)")), 30000);
      var fail = (error) => { clearTimeout(timer); reject(error); };

      var result = sendemail(admin.email, "Admin report - " + new Date().toDateString(), message, (mailError) => {
        if (mailError) {
          fail(mailError);
        } else {
          clearTimeout(timer);
          resolve();
        }
      }, attachments);

      // catches errors if sendemail is an async function
      if (result && typeof result.catch === "function") result.catch(fail);
    });

    res.json({ "message": "The report has been sent to " + admin.email });
  } catch (error) {
    console.log("FAILED while " + step + ":", error);
    res.json({ "message": "Failed while " + step, "reason": error.message });
  }
});


// escapes text so it can be used safely inside a regular expression (for the search)
var escapeRegex = function (value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
};

var NOTIFICATION_STATUSES = ["pending", "reviewed", "cancelled"];

// ------------------------------------------------------------- Admin view all notifications -------------------------------------------------------------
// GET /admin/notifications
// optional: ?status=pending|reviewed|cancelled  ?sendTo=admin|exhibitor|attendee  ?type=booth_updated
//           ?unread=true  ?search=text  ?page=1  ?limit=20
router.get("/notifications", verifyToken, isAdmin, async (req, res) => {
  var status = String(req.query.status || "").trim().toLowerCase();
  var sendTo = String(req.query.sendTo || "").trim().toLowerCase();
  var type = String(req.query.type || "").trim();
  var unread = String(req.query.unread || "").trim().toLowerCase() === "true";
  var search = String(req.query.search || "").trim();
  var page = Math.max(parseInt(req.query.page, 10) || 1, 1);
  var limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 20, 1), 100);

  if (status && NOTIFICATION_STATUSES.indexOf(status) === -1) {
    res.json({ "message": "Status must be pending, reviewed or cancelled" });
  } else {
    var db = await ConnectToDb();
    var list = db.collection("Notifications");
    var conditions = [];

    // an older notification has no status yet, so it counts as pending
    if (status === "pending") {
      conditions.push({ "$or": [{ "status": "pending" }, { "status": { "$exists": false } }] });
    } else if (status) {
      conditions.push({ "status": status });
    }
    if (sendTo) {
      conditions.push({ "sendTo": sendTo });
    }
    if (type) {
      conditions.push({ "type": type });
    }
    if (unread) {
      conditions.push({ "isRead": false });
    }
    if (search) {
      var pattern = new RegExp(escapeRegex(search), "i");
      conditions.push({ "$or": [{ "title": pattern }, { "message": pattern }] });
    }

    var filter = conditions.length > 0 ? { "$and": conditions } : {};

    var results = await Promise.all([
      list.countDocuments(filter),
      list.find(filter).sort({ "createdAt": -1 }).skip((page - 1) * limit).limit(limit).toArray(),
      list.countDocuments({}),
      list.countDocuments({ "status": "reviewed" }),
      list.countDocuments({ "status": "cancelled" }),
      list.countDocuments({ "isRead": false })
    ]);

    var total = results[0];
    var all = results[2];

    res.json({
      "message": "success",
      "total": total,
      "page": page,
      "limit": limit,
      "pages": Math.ceil(total / limit),
      "counts": {
        "all": all,
        "pending": all - results[3] - results[4],
        "reviewed": results[3],
        "cancelled": results[4],
        "unread": results[5]
      },
      "data": results[1]
    });
  }
});

// ------------------------------------------------------------- Admin changes the status of one notification -------------------------------------------------------------
// PUT /admin/notifications/:id/status   body: { "status": "reviewed" }  (or "cancelled", or "pending" to undo)
router.put("/notifications/:id/status", verifyToken, isAdmin, async (req, res) => {
  var id = req.params.id;
  var status = String((req.body && req.body.status) || "").trim().toLowerCase();

  if (!ObjectId.isValid(id)) {
    res.json({ "message": "Invalid notification id" });
  } else if (NOTIFICATION_STATUSES.indexOf(status) === -1) {
    res.json({ "message": "Status must be reviewed, cancelled or pending" });
  } else {
    var db = await ConnectToDb();
    var notification = await db.collection("Notifications").findOne({ "_id": new ObjectId(id) });

    if (!notification) {
      res.json({ "message": "Notification not found" });
    } else if ((notification.status || "pending") === status) {
      res.json({ "message": "Status is already " + status });
    } else {
      var changes = {
        "status": status,
        "statusChangedBy": new ObjectId(req.user.id),
        "statusChangedAt": new Date()
      };

      // a reviewed notification counts as read, going back to pending does not undo that
      if (status === "reviewed") {
        changes["isRead"] = true;
      }

      await db.collection("Notifications").updateOne({ "_id": notification._id }, { "$set": changes });

      res.json({
        "message": "Notification marked as " + status,
        "data": Object.assign({}, notification, changes)
      });
    }
  }
});

// ------------------------------------------------------------- Admin changes the status of many notifications -------------------------------------------------------------
// PUT /admin/notifications/status   body: { "ids": ["...", "..."], "status": "reviewed" }
router.put("/notifications/status", verifyToken, isAdmin, async (req, res) => {
  var body = req.body || {};
  var ids = Array.isArray(body.ids) ? body.ids.map(function (i) { return String(i).trim(); }) : [];
  var status = String(body.status || "").trim().toLowerCase();

  if (ids.length === 0) {
    res.json({ "message": "Send the ids of the notifications" });
  } else if (ids.length > 200) {
    res.json({ "message": "You can change at most 200 notifications at once" });
  } else if (ids.some(function (i) { return !ObjectId.isValid(i); })) {
    res.json({ "message": "One of the ids is invalid" });
  } else if (NOTIFICATION_STATUSES.indexOf(status) === -1) {
    res.json({ "message": "Status must be reviewed, cancelled or pending" });
  } else {
    var db = await ConnectToDb();
    var changes = {
      "status": status,
      "statusChangedBy": new ObjectId(req.user.id),
      "statusChangedAt": new Date()
    };

    if (status === "reviewed") {
      changes["isRead"] = true;
    }

    var result = await db.collection("Notifications").updateMany(
      { "_id": { "$in": ids.map(function (i) { return new ObjectId(i); }) } },
      { "$set": changes }
    );

    res.json({
      "message": result.matchedCount + " notification(s) marked as " + status,
      "matched": result.matchedCount,
      "status": status
    });
  }
});

// ------------------------------------------------------------- Admin deletes one notification -------------------------------------------------------------
// DELETE /admin/notifications/:id
router.delete("/notifications/:id", verifyToken, isAdmin, async (req, res) => {
  var id = req.params.id;

  if (!ObjectId.isValid(id)) {
    res.json({ "message": "Invalid notification id" });
  } else {
    var db = await ConnectToDb();
    var notification = await db.collection("Notifications").findOne({ "_id": new ObjectId(id) });

    if (!notification) {
      res.json({ "message": "Notification not found" });
    } else {
      await db.collection("Notifications").deleteOne({ "_id": notification._id });

      res.json({
        "message": "Notification deleted successfully",
        "data": { "_id": notification._id, "title": notification.title }
      });
    }
  }
});

// ------------------------------------------------------------- Admin deletes many notifications -------------------------------------------------------------
// DELETE /admin/notifications   body: { "ids": ["...", "..."] }
//                               or { "status": "cancelled" } to delete every notification with that status
router.delete("/notifications", verifyToken, isAdmin, async (req, res) => {
  var body = req.body || {};
  var ids = Array.isArray(body.ids) ? body.ids.map(function (i) { return String(i).trim(); }) : [];
  var status = String(body.status || "").trim().toLowerCase();

  if (ids.length === 0 && !status) {
    res.json({ "message": "Send the ids of the notifications, or a status to delete" });
  } else if (ids.length > 200) {
    res.json({ "message": "You can delete at most 200 notifications at once" });
  } else if (ids.some(function (i) { return !ObjectId.isValid(i); })) {
    res.json({ "message": "One of the ids is invalid" });
  } else if (ids.length === 0 && ["reviewed", "cancelled"].indexOf(status) === -1) {
    // pending ones are never deleted in bulk by status, so no unseen notification is lost
    res.json({ "message": "Bulk delete by status works only for reviewed or cancelled" });
  } else {
    var db = await ConnectToDb();
    var filter = ids.length > 0
      ? { "_id": { "$in": ids.map(function (i) { return new ObjectId(i); }) } }
      : { "status": status };

    var result = await db.collection("Notifications").deleteMany(filter);

    res.json({
      "message": result.deletedCount + " notification(s) deleted",
      "deleted": result.deletedCount
    });
  }
});


// ------------------------------------------------------------- Admin view messages -------------------------------------------------------------
var escapeRegex = function (value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
};

// every message the admin can see: sent to "admin" (exhibitor messages) or sent to this admin's id
var adminMessageFilter = function (adminId) {
  return { "$or": [{ "to": "admin" }, { "receiver": new ObjectId(adminId) }] };
};

// adds "status" (read / unread) and "text" so the page does not need to know the old and new field names
var shapeMessage = function (m) {
  m["status"] = m.isRead === true ? "read" : "unread";
  m["text"] = m.message || m.content || "";
  return m;
};

// ------------------------------------------------------------- Admin views all messages -------------------------------------------------------------
// GET /admin/messages
// optional: ?status=read|unread  ?search=text  ?page=1  ?limit=20
router.get("/messages", verifyToken, isAdmin, async (req, res) => {
  var status = String(req.query.status || "").trim().toLowerCase();
  var search = String(req.query.search || "").trim();
  var page = Math.max(parseInt(req.query.page, 10) || 1, 1);
  var limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 20, 1), 100);

  if (status && status !== "read" && status !== "unread") {
    res.json({ "message": "Status must be read or unread" });
  } else {
    var db = await ConnectToDb();
    var list = db.collection("Messages");
    var mine = adminMessageFilter(req.user.id);
    var conditions = [mine];

    if (status === "read") {
      conditions.push({ "isRead": true });
    } else if (status === "unread") {
      conditions.push({ "isRead": { "$ne": true } });
    }
    if (search) {
      var pattern = new RegExp(escapeRegex(search), "i");
      conditions.push({
        "$or": [
          { "subject": pattern },
          { "message": pattern },
          { "content": pattern },
          { "exhibitorName": pattern },
          { "exhibitionName": pattern }
        ]
      });
    }

    var filter = { "$and": conditions };

    var results = await Promise.all([
      list.countDocuments(filter),
      list.find(filter).sort({ "createdAt": -1 }).skip((page - 1) * limit).limit(limit).toArray(),
      list.countDocuments(mine),
      list.countDocuments({ "$and": [mine, { "isRead": true }] })
    ]);

    var total = results[0];

    res.json({
      "message": "success",
      "total": total,
      "page": page,
      "limit": limit,
      "pages": Math.ceil(total / limit),
      "counts": {
        "all": results[2],
        "read": results[3],
        "unread": results[2] - results[3]
      },
      "data": results[1].map(shapeMessage)
    });
  }
});

// ------------------------------------------------------------- Admin opens one message (it becomes read) -------------------------------------------------------------
// GET /admin/messages/:id
router.get("/messages/:id", verifyToken, isAdmin, async (req, res) => {
  var id = req.params.id;

  if (!ObjectId.isValid(id)) {
    res.json({ "message": "Invalid message id" });
  } else {
    var db = await ConnectToDb();
    var message = await db.collection("Messages").findOne({
      "$and": [{ "_id": new ObjectId(id) }, adminMessageFilter(req.user.id)]
    });

    if (!message) {
      res.json({ "message": "Message not found" });
    } else {
      // opening a message marks it as read
      if (message.isRead !== true) {
        var changes = { "isRead": true, "readAt": new Date(), "readBy": new ObjectId(req.user.id) };
        await db.collection("Messages").updateOne({ "_id": message._id }, { "$set": changes });
        message = Object.assign({}, message, changes);
      }

      res.json({ "message": "success", "data": shapeMessage(message) });
    }
  }
});

// ------------------------------------------------------------- Admin changes the status of one message -------------------------------------------------------------
// PUT /admin/messages/:id/status   body: { "status": "read" }  or  { "status": "unread" }
router.put("/messages/:id/status", verifyToken, isAdmin, async (req, res) => {
  var id = req.params.id;
  var status = String((req.body && req.body.status) || "").trim().toLowerCase();

  if (!ObjectId.isValid(id)) {
    res.json({ "message": "Invalid message id" });
  } else if (status !== "read" && status !== "unread") {
    res.json({ "message": "Status must be read or unread" });
  } else {
    var db = await ConnectToDb();
    var message = await db.collection("Messages").findOne({
      "$and": [{ "_id": new ObjectId(id) }, adminMessageFilter(req.user.id)]
    });

    if (!message) {
      res.json({ "message": "Message not found" });
    } else if (shapeMessage(Object.assign({}, message)).status === status) {
      res.json({ "message": "Message is already " + status });
    } else {
      var changes = status === "read"
        ? { "isRead": true, "readAt": new Date(), "readBy": new ObjectId(req.user.id) }
        : { "isRead": false, "readAt": null, "readBy": null };

      await db.collection("Messages").updateOne({ "_id": message._id }, { "$set": changes });

      res.json({
        "message": "Message marked as " + status,
        "data": shapeMessage(Object.assign({}, message, changes))
      });
    }
  }
});

// ------------------------------------------------------------- Admin changes the status of many messages -------------------------------------------------------------
// PUT /admin/messages/status   body: { "ids": ["...", "..."], "status": "read" }
//                              or { "all": true, "status": "read" } to change every message
router.put("/messages/status", verifyToken, isAdmin, async (req, res) => {
  var body = req.body || {};
  var ids = Array.isArray(body.ids) ? body.ids.map(function (i) { return String(i).trim(); }) : [];
  var all = body.all === true;
  var status = String(body.status || "").trim().toLowerCase();

  if (status !== "read" && status !== "unread") {
    res.json({ "message": "Status must be read or unread" });
  } else if (ids.length === 0 && !all) {
    res.json({ "message": "Send the ids of the messages, or all: true" });
  } else if (ids.length > 200) {
    res.json({ "message": "You can change at most 200 messages at once" });
  } else if (ids.some(function (i) { return !ObjectId.isValid(i); })) {
    res.json({ "message": "One of the ids is invalid" });
  } else {
    var db = await ConnectToDb();
    var conditions = [adminMessageFilter(req.user.id)];

    if (!all) {
      conditions.push({ "_id": { "$in": ids.map(function (i) { return new ObjectId(i); }) } });
    }

    var changes = status === "read"
      ? { "isRead": true, "readAt": new Date(), "readBy": new ObjectId(req.user.id) }
      : { "isRead": false, "readAt": null, "readBy": null };

    var result = await db.collection("Messages").updateMany({ "$and": conditions }, { "$set": changes });

    res.json({
      "message": result.matchedCount + " message(s) marked as " + status,
      "matched": result.matchedCount,
      "status": status
    });
  }
});

// ------------------------------------------------------------- Admin deletes one message -------------------------------------------------------------
// DELETE /admin/messages/:id
router.delete("/messages/:id", verifyToken, isAdmin, async (req, res) => {
  var id = req.params.id;

  if (!ObjectId.isValid(id)) {
    res.json({ "message": "Invalid message id" });
  } else {
    var db = await ConnectToDb();
    var message = await db.collection("Messages").findOne({
      "$and": [{ "_id": new ObjectId(id) }, adminMessageFilter(req.user.id)]
    });

    if (!message) {
      res.json({ "message": "Message not found" });
    } else {
      await db.collection("Messages").deleteOne({ "_id": message._id });

      res.json({
        "message": "Message deleted successfully",
        "data": { "_id": message._id, "subject": message.subject || null }
      });
    }
  }
});

// ------------------------------------------------------------- Admin deletes many messages -------------------------------------------------------------
// DELETE /admin/messages   body: { "ids": ["...", "..."] }
//                          or { "status": "read" } to delete every message that is already read
router.delete("/messages", verifyToken, isAdmin, async (req, res) => {
  var body = req.body || {};
  var ids = Array.isArray(body.ids) ? body.ids.map(function (i) { return String(i).trim(); }) : [];
  var status = String(body.status || "").trim().toLowerCase();

  if (ids.length === 0 && !status) {
    res.json({ "message": "Send the ids of the messages, or status read to delete" });
  } else if (ids.length > 200) {
    res.json({ "message": "You can delete at most 200 messages at once" });
  } else if (ids.some(function (i) { return !ObjectId.isValid(i); })) {
    res.json({ "message": "One of the ids is invalid" });
  } else if (ids.length === 0 && status !== "read") {
    // unread messages are never deleted in bulk, so nothing unseen is lost
    res.json({ "message": "Bulk delete by status works only for read messages" });
  } else {
    var db = await ConnectToDb();
    var conditions = [adminMessageFilter(req.user.id)];

    if (ids.length > 0) {
      conditions.push({ "_id": { "$in": ids.map(function (i) { return new ObjectId(i); }) } });
    } else {
      conditions.push({ "isRead": true });
    }

    var result = await db.collection("Messages").deleteMany({ "$and": conditions });

    res.json({
      "message": result.deletedCount + " message(s) deleted",
      "deleted": result.deletedCount
    });
  }
});


module.exports = router;