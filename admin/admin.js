var express = require("express");
var router = express.Router();
var bcrypt = require("bcrypt");
var jwt = require("jsonwebtoken");
var { MongoClient } = require('mongodb');
var crypto = require("crypto");
var { sendResetLink } = require("../controller/sendemail");

// ---------- Database connection ----------
var mongoserver = new MongoClient(process.env.MONGO_URL);
var db = mongoserver.db('Mernproject');

// Read JSON sent by React
router.use(express.json());


module.exports = router;