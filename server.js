const express = require('express');
require("dotenv").config();
const cors = require('cors');
const UserRouter = require('./user/user');
const { ConnectToDb } = require('./mongo');
const ChatbotRouter = require('./router/chatbot');

const server = express();
server.use(cors());
server.use(express.json());

// Routes
server.use('/user', UserRouter);
server.use('/chatbot' , ChatbotRouter)

server.get("/", (req, res) => {
  res.json({ msg: "API is running successfully!" });
});

// Fallback port 5000 lagaya hai taake .env missing hone par bhi chale
const PORT = process.env.PORT || 5000;

if (process.env.NODE_ENV !== 'production') {
  server.listen(PORT, async () => {
    console.log(`Server running on http://localhost:${PORT}`);
    try {
      await ConnectToDb();
    } catch (err) {
      console.error("DB connection failed on startup");
    }
  });
}

module.exports = server;