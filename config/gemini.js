
var { GoogleGenAI } = require("@google/genai");
require("dotenv").config();

var ai = new GoogleGenAI({
    apiKey: process.env.GEMINI_API_KEY
});

module.exports = ai;
