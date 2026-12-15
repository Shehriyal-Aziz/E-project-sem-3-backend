const { MongoClient } = require("mongodb");
require("dotenv").config();

let URL = process.env.MONGO_URL;
let cachedDb = null;

async function ConnectToDb() {
  if (cachedDb) return cachedDb;
  
  try {
    const mongoserver = new MongoClient(URL);
    await mongoserver.connect();
    console.log("Connected to MongoDB");
  cachedDb = mongoserver.db("sample_mflix");
    return cachedDb;
  } catch (error) {
    console.error("Failed to connect to MongoDB:", error);
    throw error;
  }
}

module.exports = { ConnectToDb };