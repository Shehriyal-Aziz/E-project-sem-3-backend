require('dotenv').config();
var express = require('express');
var cors = require('cors');
var adminapi = require('./Admin/admin.js');
var userapi = require('./user/user.js');
var exhibitorapi = require('./Exhibitor/Exhibitor.js');

var server = express();

server.use(express.json());
server.use(cors());

// makes uploaded logos and documents available in the browser
server.use('/uploads', express.static('uploads'));


// test route to check the server is running
server.get('/', (req, res) => {
    res.json({ "message": "Server is running" });
});

server.use('/admin', adminapi);
server.use('/user', userapi);
server.use('/exhibitor', exhibitorapi);


var PORT = process.env.PORT || 5000;

server.listen(PORT, () => {
    console.log("Server is running on port: " + PORT);
});