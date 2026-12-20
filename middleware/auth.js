var jwt = require("jsonwebtoken");
var { ObjectId } = require("mongodb");
var { ConnectToDb } = require("../mongo");

// ---------- Check the token and load the logged in user ----------
var verifyToken = (req, res, next) => {
  var authHeader = req.headers.authorization || "";
  var token = "";

  // token can come from the Bearer header or from the request body
  if (authHeader.startsWith("Bearer ")) {
    token = authHeader.split(" ")[1];
  } else {
    token = String((req.body && req.body.token) || "").trim();
  }

  if (!token) {
    res.json({
      "message": "Please login first",
      "error": "Access denied. Token required"
    });
  } else {
    jwt.verify(token, process.env.JWT_SECRET, async (err, decoded) => {
      if (err) {
        res.json({
          "message": "Please login first",
          "error": "Invalid or expired token"
        });
      } else if (!ObjectId.isValid(decoded.id)) {
        res.json({
          "message": "Please login first",
          "error": "Invalid token data"
        });
      } else {
        var db = await ConnectToDb();

        // role is read from the database, so a changed role works at once
        var user = await db.collection("users").findOne({
          "_id": new ObjectId(decoded.id)
        });

        if (!user) {
          res.json({
            "message": "No user was found"
          });
        } else if (user.status === "pending") {
          res.json({
            "message": "Please confirm your email first"
          });
        } else if (user.status === "blocked") {
          res.json({
            "message": "Your account is blocked"
          });
        } else {
          req.user = {
            "id": String(user._id),
            "role": user.role,
            "name": user.name,
            "email": user.email
          };
          next();
        }
      }
    });
  }
};

// ---------- Allow only some roles ----------
var allowRoles = function () {
  var roles = Array.prototype.slice.call(arguments);

  return function (req, res, next) {
    if (!req.user) {
      res.json({
        "message": "Please login first"
      });
    } else if (roles.indexOf(req.user.role) === -1) {
      res.json({
        "message": "Access denied",
        "error": "Only " + roles.join(" or ") + " can use this route"
      });
    } else {
      next();
    }
  };
};

var isAdmin = allowRoles("admin");
var isExhibitor = allowRoles("exhibitor");
var isAttendee = allowRoles("attendee");

module.exports = verifyToken;
module.exports.verifyToken = verifyToken;
module.exports.allowRoles = allowRoles;
module.exports.isAdmin = isAdmin;
module.exports.isExhibitor = isExhibitor;
module.exports.isAttendee = isAttendee;