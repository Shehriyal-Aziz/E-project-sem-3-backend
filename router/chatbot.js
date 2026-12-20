var express = require('express');
var router = express.Router();


var { chatbot } = require("../controller/chatbotcontroller")
console.log("Chatbot function:", typeof chatbot);

router.post('/ask', chatbot);

module.exports = router; 