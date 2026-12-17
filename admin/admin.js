var express = require("express");
var jwt = require("jsonwebtoken");
var bcrypt = require("bcryptjs");
var multer = require("multer");
var sendemail = require("../service/emailservice.js");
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
router.post("/assignbooth", async (req, res) => {
  var data = req.body || {};
  var token = String(data.token || "").trim();
  var userid = String(data.userid || "").trim();

  jwt.verify(token, process.env.JWT_SECRET, async (err, decoded) => {
    if (err) {
      return res.json({ "message": "Please login first", "reason": err.message });
    }
    if (userid !== decoded.id) {
      return res.json({ "message": "User id does not match the logged in user" });
    }

    try {
      var expoId = String(data.expoId || "").trim();
      var hallNumber = String(data.hallNumber || "").trim();
      var boothNumber = String(data.boothNumber || "").trim();
      var venue = String(data.venue || "").trim();

      var admin = await db.collection("users").findOne({ _id: new ObjectId(userid) });

      if (!admin || admin.role !== "admin") {
        return res.json({ "message": "Only an admin can assign a hall and booth" });
      }
      if (!ObjectId.isValid(expoId)) {
        return res.json({ "message": "Invalid expo id" });
      }
      if (!hallNumber || !boothNumber) {
        return res.json({ "message": "Hall number and booth number are required" });
      }

      var expo = await db.collection("expos").findOne({ _id: new ObjectId(expoId) });

      if (!expo) {
        return res.json({ "message": "Expo not found" });
      }
      if (expo.status === "rejected") {
        return res.json({ "message": "Cannot assign a booth to a rejected expo" });
      }

      // A booth number must not repeat in any hall (ignores upper/lower case)
      var boothTaken = await db.collection("expos").findOne(
        {
          "_id": { $ne: expo._id },
          "boothNumber": boothNumber,
          "status": { $ne: "rejected" }
        },
        { collation: { locale: "en", strength: 2 } }
      );

      if (boothTaken) {
        return res.json({ "message": "Booth " + boothNumber + " is already taken. Choose another booth" });
      }

      // keep the current venue if the admin does not send a new one
      venue = venue || String(expo.venue || "").trim();

      if (!venue) {
        return res.json({ "message": "Venue is required" });
      }

      var changes = {
        "venue": venue,
        "hallNumber": hallNumber,
        "boothNumber": boothNumber,
        "boothAssignedBy": admin._id,
        "boothAssignedAt": new Date()
      };

      await db.collection("expos").updateOne({ _id: expo._id }, { $set: changes });

      var exhibitor = await db.collection("users").findOne({ _id: expo.createdBy.userid });

      if (!exhibitor) {
        return res.json({ "message": "Hall and booth saved, but the exhibitor was not found" });
      }

      // "updated" if a hall or booth was already there
      var action = expo.hallNumber || expo.boothNumber ? "updated" : "assigned";
      var title = "Venue, hall and booth " + action;
      var message = "The venue, hall and booth for your expo \"" + expo.title + "\" have been " + action +
        ". Venue: " + venue + ", Hall: " + hallNumber + ", Booth: " + boothNumber + ".";

      // 1. Save the notification
      var notification = {
        "sendTo": "exhibitor",
        "userid": exhibitor._id,
        "exhibitionid": expo._id,
        "title": title,
        "message": message,
        "isRead": false,
        "createdAt": new Date()
      };

      await db.collection("Notifications").insertOne(notification);

      // 2. Send the email
      // Makes text safe to place inside HTML
      var escapeHtml = (value) => String(value)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");

      var html = "<p>Dear " + escapeHtml(exhibitor.name || exhibitor.email) + ",</p><p>" + escapeHtml(message) + "</p>";
      var emailError = null;

      try {
        var info = await new Promise((resolve, reject) => {
          sendemail(exhibitor.email, title, html, (err, info) => (err ? reject(err) : resolve(info)));
        });
        console.log("Email sent:", info.response);
      } catch (error) {
        console.log("Email failed:", error.stack);
        emailError = error.message;
      }

      res.json({
        "message": "Venue, hall and booth " + action,
        "data": { ...expo, ...changes },
        "notification": notification,
        "emailSent": !emailError,
        "emailError": emailError,
        "sentTo": exhibitor.email
      });
    } catch (error) {
      console.log("Assign booth failed:", error.message);
      res.json({ "message": "Could not assign hall and booth" });
    }
  });
});


// ------------------------------- Admin gets all booths of an expo ---------------------------------------------

router.get('/getbooths/:expoId', async (req, res) => {

    var expoId = req.params.expoId;

    var expo = await db.collection('expos').findOne({
        "_id": new ObjectId(expoId)
    });

    if (!expo) {
        return res.json({ "message": "Expo Not Found" });
    }

    var data = await db.collection('booths').find({
        "expo": expo._id
    }).toArray();

    res.json({
        "count": data.length,
        "data": data
    });

});

router.put('/updatebooth/:id', async (req, res) => {

    var id = req.params.id;
    var data = req.body;

    var booth = await db.collection('booths').findOne({
        "_id": new ObjectId(id)
    });

    if (booth) {

        var boothNumber = data.boothNumber || booth.boothNumber;
        var type = data.type || booth.type;
        var price = data.price !== undefined ? data.price : booth.price;

        if (!boothNumber || price == null || price < 0) {
            return res.json({ "message": "Invalid Booth Number or Price" });
        }

        if (!['standard', 'premium', 'corner', 'island'].includes(type)) {
            return res.json({ "message": "Invalid Booth Type" });
        }

        if (data.status !== undefined) {

            if (!['available', 'reserved', 'blocked'].includes(data.status)) {
                return res.json({ "message": "Invalid Booth Status" });
            }

            if (booth.status === 'assigned') {
                return res.json({ "message": "Assigned Booth Cannot Be Updated" });
            }

        }

        var check = await db.collection('booths').findOne({
            "expo": booth.expo,
            "boothNumber": boothNumber,
            "_id": { $ne: booth._id }
        });

        if (check) {
            return res.json({ "message": "Booth Number Already Exist" });
        }

        var updateData = {
            "boothNumber": boothNumber,
            "hall": data.hall !== undefined ? data.hall : booth.hall,
            "type": type,
            "size": data.size !== undefined ? data.size : booth.size,
            "price": price,
            "amenities": data.amenities !== undefined ? data.amenities : booth.amenities,
            "position": data.position !== undefined ? data.position : booth.position,
            "updatedAt": new Date()
        };

        if (data.status !== undefined) {
            updateData.status = data.status;
        }

        var update = await db.collection('booths').updateOne(
            { "_id": new ObjectId(id) },
            { $set: updateData }
        );

        res.json({ "message": "Booth Updated" });

    }
    else {
        res.json({ "message": "Booth Not Found" });
    }

});

router.delete('/deletebooth/:id', async (req, res) => {

    var id = req.params.id;

    var check = await db.collection('booths').findOne({
        "_id": new ObjectId(id)
    });

    if (check) {

        if (check.status === 'assigned') {
            return res.json({
                "message": "Booth Is Assigned To Exhibitor"
            });
        }

        var del = await db.collection('booths').deleteOne({
            "_id": new ObjectId(id)
        });

        res.json({
            "message": "Booth Deleted"
        });

    }
    else {
        res.json({
            "message": "Booth Not Found"
        });
    }

});

router.put('/assignbooth/:id', async (req, res) => {

    var id = req.params.id;
    var data = req.body;

    var booth = await db.collection('booths').findOne({
        "_id": new ObjectId(id)
    });

    if (!booth) {
        return res.json({ "message": "Booth Not Found" });
    }

    var exhibitor = await db.collection('exhibitors').findOne({
        "_id": new ObjectId(data.exhibitorId)
    });

    if (!exhibitor) {
        return res.json({ "message": "Exhibitor Not Found" });
    }

    if (exhibitor.status !== 'approved') {
        return res.json({ "message": "Exhibitor Not Approved" });
    }

    if (String(exhibitor.expo) !== String(booth.expo)) {
        return res.json({ "message": "Different Expo" });
    }

    if (exhibitor.booth) {
        return res.json({ "message": "Exhibitor Already Has A Booth" });
    }

    if (!['available', 'reserved'].includes(booth.status) || booth.exhibitor) {
        return res.json({ "message": "Booth Not Available" });
    }

    var update = await db.collection('booths').updateOne(
        { "_id": new ObjectId(id) },
        {
            $set: {
                "status": "assigned",
                "exhibitor": exhibitor._id,
                "assignedAt": new Date()
            }
        }
    );

    await db.collection('exhibitors').updateOne(
        { "_id": exhibitor._id },
        {
            $set: {
                "booth": booth._id
            }
        }
    );
    res.json({
        "message": "Booth Assigned Successfully"
    });

});

router.get('/getapplications', async (req, res) => {

    var data = await db.collection('exhibitors').find().toArray();

    res.json({
        "total": data.length,
        "data": data
    });

});

router.get('/getapplication/:id', async (req, res) => {

    var id = req.params.id;

    var exhibitor = await db.collection('exhibitors').findOne({
        "_id": new ObjectId(id)
    });

    if (exhibitor) {

        var user = await db.collection('users').findOne({
            "_id": exhibitor.user
        });

        var expo = await db.collection('expos').findOne({
            "_id": exhibitor.expo
        });

        var booth = null;

        if (exhibitor.booth) {
            booth = await db.collection('booths').findOne({
                "_id": exhibitor.booth
            });
        }

        res.json({
            "exhibitor": exhibitor,
            "user": user,
            "expo": expo,
            "booth": booth
        });

    }
    else {
        res.json({
            "message": "Application Not Found"
        });
    }

});

router.put('/approveapplication/:id', async (req, res) => {

    var id = req.params.id;

    var exhibitor = await db.collection('exhibitors').findOne({
        "_id": new ObjectId(id)
    });

    if (exhibitor) {

        if (exhibitor.status !== 'pending') {
            return res.json({
                "message": "Application Already Reviewed"
            });
        }

        var update = await db.collection('exhibitors').updateOne(
            {
                "_id": new ObjectId(id),
                "status": "pending"
            },
            {
                $set: {
                    "status": "approved",
                    "reviewedBy": req.user._id,
                    "reviewedAt": new Date()
                }
            }
        );

        if (update.modifiedCount > 0) {

            

            res.json({
                "message": "Application Approved"
            });

        }
        else {
            res.json({
                "message": "Application Already Reviewed"
            });
        }

    }
    else {
        res.json({
            "message": "Exhibitor Not Found"
        });
    }

});

router.put('/rejectapplication/:id', async (req, res) => {

    var id = req.params.id;
    var data = req.body;

    var reason = data.reason;

    if (!reason || reason.trim().length < 5) {
        return res.json({
            "message": "Rejection Reason Required (Minimum 5 Characters)"
        });
    }

    var exhibitor = await db.collection('exhibitors').findOne({
        "_id": new ObjectId(id)
    });

    if (exhibitor) {

        if (exhibitor.status !== 'pending') {
            return res.json({
                "message": "Application Already Reviewed"
            });
        }

        var update = await db.collection('exhibitors').updateOne(
            {
                "_id": new ObjectId(id),
                "status": "pending"
            },
            {
                $set: {
                    "status": "rejected",
                    "rejectionReason": reason,
                    "reviewedBy": req.user._id,
                    "reviewedAt": new Date()
                }
            }
        );

        if (update.modifiedCount > 0) {

            

            res.json({
                "message": "Application Rejected"
            });

        }
        else {
            res.json({
                "message": "Application Already Reviewed"
            });
        }

    }
    else {
        res.json({
            "message": "Exhibitor Not Found"
        });
    }

});

router.post('/addpresenter', async (req, res) => {
    var data = req.body;

    var name = data.name;
    var designation = data.designation;
    var company = data.company;
    var bio = data.bio;
    var photo = data.photo;
    var email = data.email;

    var check = await db.collection('presenters').findOne({
        email: email
    });

    if (check) {
        res.json({ message: "Presenter already exists" });
    }
    else {
        var result = await db.collection('presenters').insertOne({
            name: name,
            designation: designation,
            company: company,
            bio: bio,
            photo: photo,
            email: email
        });

        res.json(result);
    }
});

router.get('/getpresenters', async (req, res) => {
    var data = await db.collection('presenters').find().toArray();

    res.json(data);
});

router.put('/updatepresenter/:id', async (req, res) => {
    var id = req.params.id;
    var data = req.body;

    if (!ObjectId.isValid(id)) {
        return res.json({ message: "Invalid ID" });
    }

    var check = await db.collection('presenters').findOne({
        _id: new ObjectId(id)
    });

    if (check) {
        var update = await db.collection('presenters').updateOne(
            { _id: new ObjectId(id) },
            {
                $set: {
                    name: data.name || check.name,
                    designation: data.designation || check.designation,
                    company: data.company || check.company,
                    bio: data.bio || check.bio,
                    photo: data.photo || check.photo,
                    email: data.email || check.email
                }
            }
        );

        res.json({ message: "Presenter updated" });
    }
    else {
        res.json({ message: "Presenter not found" });
    }
});

router.delete('/deletepresenter/:id', async (req, res) => {
    var id = req.params.id;

    if (!ObjectId.isValid(id)) {
        return res.json({ message: "Invalid ID" });
    }

    var check = await db.collection('presenters').findOne({
        _id: new ObjectId(id)
    });

    if (check) {
        var session = await db.collection('sessions').findOne({
            presenters: new ObjectId(id)
        });

        if (session) {
            res.json({ message: "Presenter is used in sessions" });
        }
        else {
            await db.collection('presenters').deleteOne({
                _id: new ObjectId(id)
            });

            res.json({ message: "Presenter deleted" });
        }
    }
    else {
        res.json({ message: "Presenter not found" });
    }
});

router.post('/addsession/:expoId', async (req, res) => {
    var expoId = req.params.expoId;
    var data = req.body;

    if (!ObjectId.isValid(expoId)) {
        return res.json({ message: "Invalid Expo ID" });
    }

    var expo = await db.collection('expos').findOne({
        _id: new ObjectId(expoId)
    });

    if (!expo) {
        return res.json({ message: "Expo not found" });
    }

    if (!data.title || !data.startTime || !data.endTime) {
        return res.json({ message: "Title, Start Time and End Time required" });
    }

    if (new Date(data.endTime) <= new Date(data.startTime)) {
        return res.json({ message: "End time must be after start time" });
    }

    var result = await db.collection('sessions').insertOne({
        title: data.title,
        topic: data.topic,
        description: data.description,
        type: data.type || "seminar",
        presenters: data.presenters || [],
        hall: data.hall,
        startTime: new Date(data.startTime),
        endTime: new Date(data.endTime),
        capacity: data.capacity,
        status: data.status || "scheduled",
        expo: expo._id,
        registeredCount: 0,
        createdAt: new Date()
    });

    res.json({ message: "Session added", result });
});

router.get('/getsessions/:expoId', async (req, res) => {
    var expoId = req.params.expoId;

    if (!ObjectId.isValid(expoId)) {
        return res.json({ message: "Invalid Expo ID" });
    }

    var expo = await db.collection('expos').findOne({
        _id: new ObjectId(expoId)
    });

    if (!expo) {
        return res.json({ message: "Expo not found" });
    }

    var data = await db.collection('sessions').find({
        expo: expo._id
    }).sort({ startTime: 1 }).toArray();

    res.json(data);
});

router.delete('/deletesession/:id', async (req, res) => {
    var id = req.params.id;

    if (!ObjectId.isValid(id)) {
        return res.json({ message: "Invalid ID" });
    }

    var check = await db.collection('sessions').findOne({
        _id: new ObjectId(id)
    });

    if (!check) {
        return res.json({ message: "Session not found" });
    }

    var registration = await db.collection('expo_registrations').findOne({
        session: new ObjectId(id)
    });

    if (registration) {
        return res.json({
            message: "Session has registrations. Cancel it instead."
        });
    }

    await db.collection('sessions').deleteOne({
        _id: new ObjectId(id)
    });

    res.json({ message: "Session deleted" });
});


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

router.get('/booths', async (req, res) => {

    var data = await db.collection('booths').find().toArray();

    var total = data.length;
    var assigned = 0;
    var available = 0;
    var revenue = 0;

    data.forEach((item) => {
        if (item.status == 'assigned') {
            assigned++;
            revenue += item.price || 0;
        }

        if (item.status == 'available') {
            available++;
        }
    });

    var occupancyRate = total
        ? Math.round((assigned / total) * 100)
        : 0;

    res.json({
        total,
        assigned,
        available,
        occupancyRate,
        revenue
    });
});

router.get('/sessions', async (req, res) => {

    var data = await db.collection('expo_registrations').aggregate([
        {
            $match: {
                session: { $ne: null },
                status: { $ne: 'cancelled' }
            }
        },
        {
            $group: {
                _id: '$session',
                registrations: { $sum: 1 },
                attended: {
                    $sum: {
                        $cond: ['$checkedIn', 1, 0]
                    }
                },
                bookmarks: {
                    $sum: {
                        $cond: ['$bookmarked', 1, 0]
                    }
                }
            }
        },
        { $sort: { registrations: -1 } },
        { $limit: 10 },
        {
            $lookup: {
                from: 'sessions',
                localField: '_id',
                foreignField: '_id',
                as: 'session'
            }
        },
        { $unwind: '$session' },
        {
            $project: {
                _id: 0,
                title: '$session.title',
                type: '$session.type',
                registrations: 1,
                attended: 1,
                bookmarks: 1
            }
        }
    ]).toArray();

    res.json({
        count: data.length,
        data
    });
});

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


module.exports = router;