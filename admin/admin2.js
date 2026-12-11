var express = require("express");
var jwt = require("jsonwebtoken");
var { MongoClient, ObjectId } = require("mongodb");
var router = express.Router();

// ---------- Database connection ----------
var mongoserver = new MongoClient(process.env.MONGO_URL);
var db = mongoserver.db("Mernproject");

// admin can view all users
router.get("/users", async (req, res) => {
  var users = await db.collection("Users").find({}).toArray();
  res.json({ "users": users });
});

// admin can view all exhibitors
router.get("/exhibitors", async (req, res) => {
  var exhibitors = await db.collection("Exhibitors").find({}).toArray();
  res.json({ "exhibitors": exhibitors });
});

// admin can view all events
router.get("/events", async (req, res) => {
  var events = await db.collection("Events").find({}).toArray();
  res.json({ "events": events });
});

// admin can view all pending status
router.get("/pending", async (req, res) => {
  var pending = await db.collection("Exhibitors").find({ status: "pending" }).toArray();
  res.json({ "pending": pending });
});

// ---------- Admin changes the status of an exhibitor request ----------
router.put("/exhibitors/:id/status", async (req, res) => {

  var id = req.params.id;
  var token = req.body.token;
  var newStatus = req.body.status;   // "approved", "rejected" or "pending"

  // Step 1: secret key check
  if (!process.env.JWT_SECRET || process.env.JWT_SECRET.trim() == "") {
    res.json({ "message": "Secret key is inactive. Set JWT_SECRET in the .env file" });
  }

  // Step 2: token check
  else if (!token) {
    res.json({ "message": "Login first and send the token" });
  }

  // Step 3: id and status check
  else if (!ObjectId.isValid(id)) {
    res.json({ "message": "Invalid exhibitor id" });
  }

  else if (newStatus != "approved" && newStatus != "rejected" && newStatus != "pending") {
    res.json({ "message": "Status must be approved, rejected or pending" });
  }

  else {
    // Step 4: verify the token
    jwt.verify(token, process.env.JWT_SECRET, async function (err, decoded) {

      if (err && err.name == "TokenExpiredError") {
        res.json({ "message": "Token has expired. Login again" });
      }

      else if (err) {
        res.json({ "message": "Token is invalid or the secret key does not match. Login again" });
      }

      // Step 5: only an admin can change the status
      else if (decoded.role != "admin") {
        res.json({ "message": "Only an admin can change the exhibitor status" });
      }

      else {
        // Step 6: find the exhibitor request
        var request = await db.collection("Exhibitors").findOne({ _id: new ObjectId(id) });

        if (!request) {
          res.json({ "message": "Exhibitor request was not found" });
        }

        else if (request.status == newStatus) {
          res.json({ "message": "Status is already " + newStatus });
        }

        else {
          // Step 7: save the new status
          await db.collection("Exhibitors").updateOne(
            { _id: request._id },
            { $set: { "status": newStatus, "updatedAt": new Date() } }
          );

          // Step 8: approved means the user becomes an exhibitor, otherwise he stays an attendee
          if (newStatus == "approved") {
            await db.collection("Users").updateOne(
              { _id: request.userid },
              { $set: { "role": "exhibitor" } }
            );
          }
          else {
            await db.collection("Users").updateOne(
              { _id: request.userid },
              { $set: { "role": "attendee" } }
            );
          }

          res.json({
            "message": "Status updated successfully",
            "id": request._id,
            "status": newStatus
          });
        }
      }
    });
  }
});





module.exports = router;

