// Secure Note backend - Phase 1: Server Foundation
// All backend APIs stay in this file for now.

import express from "express";
import cors from "cors";
import dns from "node:dns";
import dotenv from "dotenv";
import { MongoClient } from "mongodb";

// Load values from .env without printing any secrets.
dotenv.config();

const app = express();

// Basic Express setup.
app.use(cors({ origin: process.env.CLIENT_URL || "*" }));
app.use(express.json());

// Server and database settings.
const port = Number(process.env.PORT) || 5000;
const databaseName = process.env.DB_NAME || "secureNote";
const mongoUri = process.env.MONGODB_URI;
const retryDelayMs = 5000;

// Some local DNS proxies cannot answer SRV lookups used by mongodb+srv.
// Use public DNS only when the system resolver points to this computer.
const systemDnsServers = dns.getServers();
const onlyLoopbackDns = systemDnsServers.every(
  (server) => server === "127.0.0.1" || server === "::1"
);
if (mongoUri?.startsWith("mongodb+srv://") && onlyLoopbackDns) {
  dns.setServers(["1.1.1.1", "8.8.8.8"]);
}

// These references are filled after the database connection succeeds.
let database;
let usersCollection;
let notesCollection;
let sharedNotesCollection;

// Simple root endpoint so we can confirm the API is running.
app.get("/", (request, response) => {
  response.json({
    message: "Secure Note API is running",
  });
});

// Health endpoint used to check the server and database.
app.get("/api/health", (request, response) => {
  response.json({
    status: "ok",
    database: database ? "connected" : "disconnected",
    timestamp: new Date().toISOString(),
  });
});

// Connect to MongoDB first, then start the server.
async function startServer() {
  if (!mongoUri) {
    console.error("MONGODB_URI is missing. Please add it to the .env file.");
    process.exit(1);
  }

  const mongoClient = new MongoClient(mongoUri);

  try {
    await mongoClient.connect();
    database = mongoClient.db(databaseName);

    // Ping the database to make sure the connection really works.
    await database.command({ ping: 1 });

    usersCollection = database.collection("users");
    notesCollection = database.collection("notes");
    sharedNotesCollection = database.collection("sharedNotes");

    app.listen(port, () => {
      console.log(`Server is running on http://localhost:${port}`);
      console.log(`Connected to database: ${databaseName}`);
    });
  } catch (error) {
    database = null;
    console.error("Failed to connect to MongoDB:", error.message);

    // Give a clear hint when the problem is a wrong username or password.
    if (error.message.includes("bad auth") || error.message.includes("authentication failed")) {
      console.error("Check the MongoDB username and password in MONGODB_URI inside .env.");
    }

    console.error(`Retrying in ${retryDelayMs / 1000} seconds...`);
    await mongoClient.close().catch(() => {});
    setTimeout(startServer, retryDelayMs);
  }
}

startServer();
