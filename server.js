require('dotenv').config();
var express = require('express');
var cors = require('cors');
var adminapi = require('./Admin/admin.js');
var userapi = require('./user/user.js');
var exhibitorapi = require('./Exhibitor/Exhibitor.js');

var server = express();

server.use(express.json());
server.use(cors());

// Only attach a route if the file really exports a router (a function)
if (typeof adminapi === 'function') {
    server.use('/admin', adminapi);
} else {
    console.log("Admin routes NOT loaded. Add 'module.exports = router;' at the bottom of Admin/admin.js");
}

if (typeof userapi === 'function') {
    server.use('/user', userapi);
} else {
    console.log("User routes NOT loaded. Add 'module.exports = router;' at the bottom of user/user.js");
}

if (typeof exhibitorapi === 'function') {
    server.use('/exhibitor', exhibitorapi);
} else {
    console.log("Exhibitor routes NOT loaded. Add 'module.exports = router;' at the bottom of exhibitor/exhibitor.js");
}

var PORT = process.env.PORT || 5000;

server.listen(PORT, () => {
    console.log("Server is running on port: " + PORT);
});