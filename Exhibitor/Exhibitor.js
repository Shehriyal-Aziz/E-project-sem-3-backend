// 1. imports
var express = require("express");
var jwt = require("jsonwebtoken");
var bcrypt = require("bcryptjs");
var multer = require("multer");
var fs = require("fs");
var { MongoClient, ObjectId } = require("mongodb");
var router = express.Router();

// 2. database
var mongoserver = new MongoClient(process.env.MONGO_URL);
var db = mongoserver.db("Mernproject");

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

//----- user view his profile----
router.get("/profile/:id", async (req, res) => {
  var id = req.params.id;
  var user = await db.collection("Users").findOne({ _id: new ObjectId(id) });
  if (!user) {
    res.json({ "message": "User not found" });
  } else {
    res.json({ "user": user });
  }
});


//----- user can update his profile-------
router.put("/profile/:id", async (req, res) => {
  var id = req.params.id;
  var updates = req.body;

  var user = await db.collection("Users").findOne({ _id: new ObjectId(id) });
  if (!user) {
    res.json({ "message": "User not found" });
  } else {
    await db.collection("Users").updateOne({ _id: new ObjectId(id) }, { $set: updates });
    res.json({ "message": "Profile updated successfully" });
  }
});


// User can view all exhibitions
router.get("/exhibitions", async (req, res) => {
  var exhibitions = await db.collection("Exhibitions").find({}).toArray();
  res.json({ "exhibitions": exhibitions });
});

// user can view his own exhibitions
router.get("/my-exhibitions/:id", async (req, res) => {
  var id = req.params.id;
  var exhibitions = await db.collection("Exhibitions").find({ userid: new ObjectId(id) }).toArray();
  res.json({ "exhibitions": exhibitions });
});

// ----------------user can become an exhibition---------- start from here-----------------
router.post("/become-exhibitor", uploadFields, async (req, res) => {

  var userid = req.body.userid;
  var email = req.body.email;
  var password = req.body.password;
  var companyName = req.body.companyName;
  var companyDescription = req.body.companyDescription;
  var logo = null;
  var companyDoc = null;

  if (req.files && req.files.logo) {
    logo = req.files.logo[0];
  }
  if (req.files && req.files.document) {
    companyDoc = req.files.document[0];
  }

  // Step 1: empty check
  if (!userid || !email || !password || !companyName || !companyDescription) {
    res.json({ "message": "Enter the data" });
  }

  // userid must be a valid MongoDB id
  else if (!ObjectId.isValid(userid)) {
    res.json({ "message": "Invalid user id" });
  }

  // company name must be alphabets only (spaces allowed)
  else if (!/^[A-Za-z ]+$/.test(companyName)) {
    res.json({ "message": "Company name must contain alphabets only" });
  }

  // Step 2: files check
  else if (!logo) {
    res.json({ "message": "Upload the company logo (image file)" });
  }
  else if (!companyDoc) {
    res.json({ "message": "Upload the company document (PDF file)" });
  }

  else {
    // Step 3: find the user in the Users collection by userid
    var user = await db.collection("Users").findOne({ _id: new ObjectId(userid) });

    if (!user) {
      res.json({ "message": "No user was found" });
    }

    // the email must belong to the same user
    else if (user.email != email) {
      res.json({ "message": "Email does not match the user" });
    }

    // Step 4: check the password
    else if (!(await bcrypt.compare(password, user.password))) {
      res.json({ "message": "Wrong password" });
    }

    // Step 5: only attendees can apply
    else if (user.role == "exhibitor") {
      res.json({ "message": "You are already an exhibitor" });
    }
    else if (user.role != "attendee") {
      res.json({ "message": "Only an attendee can apply to become an exhibitor" });
    }

    else {
      // Step 6: check if a request is already pending
      var old = await db.collection("Exhibitors").findOne({ userid: user._id, status: "pending" });

      if (old) {
        res.json({ "message": "Your request is already pending" });
      }

      // Step 7: save the request
      else {
        await db.collection("Exhibitors").insertOne({
          "userid": user._id,
          "email": email,
          "companyname": companyName,
          "companydescription": companyDescription,
          "logo": logo.path,
          "document": companyDoc.path,
          "status": "pending"
        });

        res.json({ "message": "Request sent successfully. Wait for admin approval" });
      }
    }
  }
});
// ---------------------------end of become an exhibitor------------------------------------

// ---------------------------------------- Create an exhibition ---------------------------------------------
router.post("/create-exhibition", uploadImage, async (req, res) => {

  var token = req.body.token;
  var image = req.file;

  var data = {
    "name": req.body.name,
    "booth": req.body.booth,
    "payment": req.body.payment,
    "amount": req.body.amount,
    "date": req.body.date
  };

  // Step 1: check that the secret key is active
  if (!process.env.SECRET_KEY || process.env.SECRET_KEY.trim() == "") {
    res.json({ "message": "Secret key is inactive. Set SECRET_KEY in the .env file" });
  }

  // Step 2: check that the token was sent
  else if (!token) {
    res.json({ "message": "Login first and send the token" });
  }

  else {
    // Step 3: verify the token with the secret key
    jwt.verify(token, process.env.SECRET_KEY, async function (err, decoded) {

      if (err && err.name == "TokenExpiredError") {
        res.json({ "message": "Token has expired. Login again" });
      }

      else if (err) {
        res.json({ "message": "Token is invalid or the secret key does not match. Login again" });
      }

      // Step 4: role comes from the token
      else if (decoded.role != "exhibitor") {
        res.json({ "message": "Only an exhibitor can create an exhibition" });
      }

      // Step 5: validate the exhibition data
      else if (!data.name || !data.booth || !data.payment || !data.date) {
        res.json({ "message": "No data was entered" });
      }

      else if (!/^[A-Za-z ]+$/.test(data.name)) {
        res.json({ "message": "Exhibition name must contain alphabets only" });
      }

      else if (data.payment != "free" && data.payment != "paid") {
        res.json({ "message": "Payment mode must be free or paid" });
      }

      else if (data.payment == "paid" && !data.amount) {
        res.json({ "message": "Enter the payment amount" });
      }

      else if (data.payment == "paid" && (isNaN(data.amount) || Number(data.amount) <= 0)) {
        res.json({ "message": "Payment amount must be a number greater than 0" });
      }

      // Step 6: image check
      else if (!image) {
        res.json({ "message": "Upload the exhibition image (png/jpg)" });
      }

      else {
        // Step 7: load the exhibitor from the database using the id in the token
        var user = await db.collection("Users").findOne({ _id: new ObjectId(decoded.id) });

        if (!user) {
          res.json({ "message": "No user was found" });
        }

        else if (user.role != "exhibitor") {
          res.json({ "message": "Only an exhibitor can create an exhibition" });
        }

        else {
          // free exhibition has amount 0
          var amount = 0;
          if (data.payment == "paid") {
            amount = Number(data.amount);
          }

          var imagePath = "uploads/" + image.filename;

          // Step 8: save the exhibition
          await db.collection("Exhibitions").insertOne({
            "userid": user._id,
            "exhibitorname": user.name,
            "name": data.name,
            "booth": data.booth,
            "payment": data.payment,
            "amount": amount,
            "date": data.date,
            "image": imagePath
          });

          res.json({
            "message": "Exhibition created successfully",
            "exhibition": {
              "userid": user._id,
              "exhibitorname": user.name,
              "name": data.name,
              "booth": data.booth,
              "payment": data.payment,
              "amount": amount,
              "date": data.date,
              "image": imagePath
            }
          });
        }
      }
    });
  }
});


// ---------------------------------------- Update an exhibition ----------------------------------
router.put("/update-exhibition/:id", uploadImage, async (req, res) => {

  var exhibitionId = req.params.id;
  var token = req.body.token;
  var image = req.file;

  // Step 1: check that the secret key is active
  if (!process.env.SECRET_KEY || process.env.SECRET_KEY.trim() == "") {
    res.json({ "message": "Secret key is inactive. Set SECRET_KEY in the .env file" });
  }

  // Step 2: check that the token was sent
  else if (!token) {
    res.json({ "message": "Login first and send the token" });
  }

  // Step 3: check the exhibition id
  else if (!ObjectId.isValid(exhibitionId)) {
    res.json({ "message": "Invalid exhibition id" });
  }

  else {
    // Step 4: verify the token
    jwt.verify(token, process.env.SECRET_KEY, async function (err, decoded) {

      if (err && err.name == "TokenExpiredError") {
        res.json({ "message": "Token has expired. Login again" });
      }

      else if (err) {
        res.json({ "message": "Token is invalid or the secret key does not match. Login again" });
      }

      // Step 5: role comes from the token
      else if (decoded.role != "exhibitor") {
        res.json({ "message": "Only an exhibitor can update an exhibition" });
      }

      else {
        // Step 6: find the exhibition
        var old = await db.collection("Exhibitions").findOne({ _id: new ObjectId(exhibitionId) });

        if (!old) {
          res.json({ "message": "Exhibition was not found" });
        }

        // Step 7: only the owner can update it
        else if (old.userid.toString() != decoded.id) {
          res.json({ "message": "You can update only your own exhibition" });
        }

        else {
          // Step 8: use the new value if sent, otherwise keep the old one
          var name = req.body.name || old.name;
          var booth = req.body.booth || old.booth;
          var payment = req.body.payment || old.payment;
          var date = req.body.date || old.date;
          var amountInput = req.body.amount || old.amount;

          // Step 9: validate
          if (!/^[A-Za-z ]+$/.test(name)) {
            res.json({ "message": "Exhibition name must contain alphabets only" });
          }

          else if (payment != "free" && payment != "paid") {
            res.json({ "message": "Payment mode must be free or paid" });
          }

          else if (payment == "paid" && (!amountInput || isNaN(amountInput) || Number(amountInput) <= 0)) {
            res.json({ "message": "Payment amount must be a number greater than 0" });
          }

          else {
            // free exhibition has amount 0
            var amount = 0;
            if (payment == "paid") {
              amount = Number(amountInput);
            }

            // Step 10: keep the old image unless a new one was uploaded
            var imagePath = old.image;
            if (image) {
              if (old.image && fs.existsSync(old.image)) {
                fs.unlinkSync(old.image);
              }
              imagePath = "uploads/" + image.filename;
            }

            // Step 11: save the changes
            await db.collection("Exhibitions").updateOne(
              { _id: old._id },
              {
                $set: {
                  "name": name,
                  "booth": booth,
                  "payment": payment,
                  "amount": amount,
                  "date": date,
                  "image": imagePath
                }
              }
            );

            res.json({
              "message": "Exhibition updated successfully",
              "exhibition": {
                "id": old._id,
                "userid": old.userid,
                "exhibitorname": old.exhibitorname,
                "name": name,
                "booth": booth,
                "payment": payment,
                "amount": amount,
                "date": date,
                "image": imagePath
              }
            });
          }
        }
      }
    });
  }
});


// ---------------------------------------- Delete an exhibition ---------------------------------------------
router.delete("/delete-exhibition/:id", async (req, res) => {

  var exhibitionId = req.params.id;
  var token = req.body.token;

  // Step 1: check that the secret key is active
  if (!process.env.SECRET_KEY || process.env.SECRET_KEY.trim() == "") {
    res.json({ "message": "Secret key is inactive. Set SECRET_KEY in the .env file" });
  }

  // Step 2: check that the token was sent
  else if (!token) {
    res.json({ "message": "Login first and send the token" });
  }

  // Step 3: check the exhibition id
  else if (!ObjectId.isValid(exhibitionId)) {
    res.json({ "message": "Invalid exhibition id" });
  }

  else {
    // Step 4: verify the token
    jwt.verify(token, process.env.SECRET_KEY, async function (err, decoded) {

      if (err && err.name == "TokenExpiredError") {
        res.json({ "message": "Token has expired. Login again" });
      }

      else if (err) {
        res.json({ "message": "Token is invalid or the secret key does not match. Login again" });
      }

      // Step 5: role comes from the token
      else if (decoded.role != "exhibitor") {
        res.json({ "message": "Only an exhibitor can delete an exhibition" });
      }

      else {
        // Step 6: find the exhibition
        var old = await db.collection("Exhibitions").findOne({ _id: new ObjectId(exhibitionId) });

        if (!old) {
          res.json({ "message": "Exhibition was not found" });
        }

        // Step 7: only the owner can delete it
        else if (old.userid.toString() != decoded.id) {
          res.json({ "message": "You can delete only your own exhibition" });
        }

        else {
          // Step 8: delete the image file from the uploads folder
          if (old.image && fs.existsSync(old.image)) {
            fs.unlinkSync(old.image);
          }

          // Step 9: delete the exhibition from the database
          await db.collection("Exhibitions").deleteOne({ _id: old._id });

          res.json({
            "message": "Exhibition deleted successfully",
            "id": old._id
          });
        }
      }
    });
  }
});




// --------------- View all attendees of one exhibition-------------------
router.get("/view-registrations/:exhibitionid", async (req, res) => {

  var exhibitionId = req.params.exhibitionid;

  if (!ObjectId.isValid(exhibitionId)) {
    res.json({ "message": "Invalid exhibition id" });
  }

  else {
    var exhibition = await db.collection("Exhibitions").findOne({ _id: new ObjectId(exhibitionId) });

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



//------------------------ VIEW all attendees ------------------------
router.post("/view-all-attendees/:exhibitionid", async (req, res) => {
  var body = req.body || {};
  var email = body.email;
  var password = body.password;
  var exhibitionId = req.params.exhibitionid;

  if (!email || !password) {
    res.json({ "message": "Enter email and password" });
  }
  else if (!ObjectId.isValid(exhibitionId)) {
    res.json({ "message": "Invalid exhibition id" });
  }
  else {
    var user = await db.collection("Users").findOne({ email: email });

    if (!user || user.role != "exhibitor") {
      res.json({ "message": "Exhibitor was not found" });
    }
    else if (!(await bcrypt.compare(password, user.password))) {
      res.json({ "message": "Wrong password" });
    }
    else {
      var attendees = await db.collection("Registrations").aggregate([
        { $match: { exhibitionid: new ObjectId(exhibitionId) } },
        { $lookup: { from: "Users", localField: "userid", foreignField: "_id", as: "attendee" } },
        { $unwind: "$attendee" },
        { $project: { "_id": 0, "registrationid": "$_id", "status": 1, "name": "$attendee.name", "email": "$attendee.email" } }
      ]).toArray();

      res.json({ "total": attendees.length, "attendees": attendees });
    }
  }
});

//------------------------ UPDATE all attendees ------------------------
router.put("/update-all-attendees/:exhibitionid", async (req, res) => {
  var body = req.body || {};
  var email = body.email;
  var password = body.password;
  var newStatus = body.status;
  var exhibitionId = req.params.exhibitionid;

  if (!email || !password) {
    res.json({ "message": "Enter email and password" });
  }
  else if (!ObjectId.isValid(exhibitionId)) {
    res.json({ "message": "Invalid exhibition id" });
  }
  else if (newStatus != "pending" && newStatus != "approved" && newStatus != "cancelled") {
    res.json({ "message": "Status must be pending, approved or cancelled" });
  }
  else {
    var user = await db.collection("Users").findOne({ email: email });

    if (!user || user.role != "exhibitor") {
      res.json({ "message": "Exhibitor was not found" });
    }
    else if (!(await bcrypt.compare(password, user.password))) {
      res.json({ "message": "Wrong password" });
    }
    else {
      var result = await db.collection("Registrations").updateMany(
        { exhibitionid: new ObjectId(exhibitionId) },
        { $set: { status: newStatus } }
      );

      res.json({ "message": "Attendees updated", "total": result.modifiedCount });
    }
  }
});

//------------------------ DELETE all attendees ------------------------
router.delete("/delete-all-attendees/:exhibitionid", async (req, res) => {
  var body = req.body || {};
  var email = body.email;
  var password = body.password;
  var exhibitionId = req.params.exhibitionid;

  if (!email || !password) {
    res.json({ "message": "Enter email and password" });
  }
  else if (!ObjectId.isValid(exhibitionId)) {
    res.json({ "message": "Invalid exhibition id" });
  }
  else {
    var user = await db.collection("Users").findOne({ email: email });

    if (!user || user.role != "exhibitor") {
      res.json({ "message": "Exhibitor was not found" });
    }
    else if (!(await bcrypt.compare(password, user.password))) {
      res.json({ "message": "Wrong password" });
    }
    else {
      var result = await db.collection("Registrations").deleteMany(
        { exhibitionid: new ObjectId(exhibitionId) }
      );

      res.json({ "message": "Attendees removed", "total": result.deletedCount });
    }
  }
});

// ------------------------------ Update registration status (approve or cancel) -----------------------------
router.put("/update-registration", async (req, res) => {
  var email = req.body.email;
  var password = req.body.password;
  var registrationId = req.body.registrationid;
  var newStatus = req.body.status; // "approved" or "cancelled"

  // Step 1: check the input
  if (!email || !password || !registrationId || !newStatus) {
    res.json({ "message": "Enter the data" });
  }
  else if (!ObjectId.isValid(registrationId)) {
    res.json({ "message": "Invalid registration id" });
  }
  else if (newStatus != "approved" && newStatus != "cancelled") {
    res.json({ "message": "Status must be approved or cancelled" });
  }
  else {
    // Step 2: check the exhibitor's login
    var user = await db.collection("Users").findOne({ email: email });

    if (!user) {
      res.json({ "message": "No user was found" });
    }
    else if (!(await bcrypt.compare(password, user.password))) {
      res.json({ "message": "Wrong password" });
    }
    else if (user.role != "exhibitor") {
      res.json({ "message": "Only an exhibitor can change the status" });
    }
    else {
      // Step 3: find the registration
      var registration = await db.collection("Registrations").findOne({ _id: new ObjectId(registrationId) });

      if (!registration) {
        res.json({ "message": "Registration was not found" });
      }
      else if (registration.status && registration.status != "pending") {
        res.json({ "message": "Registration is already " + registration.status });
      }
      else {
        // Step 4: save the new status
        await db.collection("Registrations").updateOne(
          { _id: registration._id },
          { $set: { status: newStatus } }
        );

        res.json({ "message": "Registration " + newStatus, "status": newStatus });
      }
    }
  }
});

//------------------------ SEND report to admin ------------------------
router.post("/send-report/:exhibitionid", async (req, res) => {
  var body = req.body || {};
  var email = body.email;
  var password = body.password;
  var exhibitionId = req.params.exhibitionid;

  if (!email || !password) {
    res.json({ "message": "Enter email and password" });
  }
  else if (!ObjectId.isValid(exhibitionId)) {
    res.json({ "message": "Invalid exhibition id" });
  }
  else {
    var user = await db.collection("Users").findOne({ email: email });

    if (!user || user.role != "exhibitor") {
      res.json({ "message": "Exhibitor was not found" });
    }
    else if (!(await bcrypt.compare(password, user.password))) {
      res.json({ "message": "Wrong password" });
    }
    else {
      var exhibition = await db.collection("Exhibitions").findOne({ _id: new ObjectId(exhibitionId) });

      if (!exhibition) {
        res.json({ "message": "Exhibition was not found" });
      }
      else {
        var list = db.collection("Registrations");
        var total = await list.countDocuments({ exhibitionid: exhibition._id });
        var approved = await list.countDocuments({ exhibitionid: exhibition._id, status: { $in: ["approved", "confirmed"] } });
        var cancelled = await list.countDocuments({ exhibitionid: exhibition._id, status: { $in: ["cancelled", "rejected"] } });

        var result = await db.collection("Reports").insertOne({
          "exhibitorid": user._id,
          "exhibitionid": exhibition._id,
          "exhibitionname": exhibition.name,
          "total": total,
          "approved": approved,
          "cancelled": cancelled,
          "pending": total - approved - cancelled,
          "expectedAmount": approved * (Number(exhibition.amount) || 0),
          "createdAt": new Date()
        });

        res.json({ "message": "Report sent to admin", "reportid": result.insertedId });
      }
    }
  }
});


//------------------------ SEND notification to admin ------------------------
router.post("/send-notification", async (req, res) => {
  var body = req.body || {};
  var email = body.email;
  var password = body.password;
  var title = body.title;
  var message = body.message;

  if (!email || !password || !title || !message) {
    res.json({ "message": "Enter email, password, title and message" });
  }
  else {
    var user = await db.collection("Users").findOne({ email: email });

    if (!user || user.role != "exhibitor") {
      res.json({ "message": "Exhibitor was not found" });
    }
    else if (!(await bcrypt.compare(password, user.password))) {
      res.json({ "message": "Wrong password" });
    }
    else {
      var result = await db.collection("Notifications").insertOne({
        "exhibitorid": user._id,
        "sendTo": "admin",
        "title": title,
        "message": message,
        "isRead": false,
        "createdAt": new Date()
      });

      res.json({ "message": "Notification sent to admin", "notificationid": result.insertedId });
    }
  }
});



module.exports = router;