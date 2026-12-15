const express = require('express');
const router = express.Router();


const { chatbot } = require("../controller/chatbotcontroller")
console.log("Chatbot function:", typeof chatbot);

router.post('/ask', chatbot);

module.exports = router; 