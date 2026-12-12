// Secure Note backend - Phase 1: Server Foundation
// Phase 2: Manual signup API
// All backend APIs stay in this file for now.

import express from "express";
import cors from "cors";
import dns from "node:dns";
import dotenv from "dotenv";
import bcrypt from "bcrypt";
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
  (server) => server === "127.0.0.1" || server === "::1",
);
if (mongoUri?.startsWith("mongodb+srv://") && onlyLoopbackDns) {
  dns.setServers(["1.1.1.1", "8.8.8.8"]);
}

// These references are filled after the database connection succeeds.
let database;
let usersCollection;
let notesCollection;
let sharedNotesCollection;

// Signup limits.
const saltRounds = 12;
const minimumPasswordLength = 8;
const maximumPasswordBytes = 72;

// Very simple email pattern: text@text.text
const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// Check the signup fields and return a list of friendly error messages.
function validateSignupInput(name, email, password) {
  const errors = [];

  if (!name) {
    errors.push("Name is required.");
  } else if (name.length > 100) {
    errors.push("Name must be 100 characters or less.");
  }

  if (!email) {
    errors.push("Email is required.");
  } else if (!emailPattern.test(email)) {
    errors.push("Email format is invalid.");
  }

  if (!password) {
    errors.push("Password is required.");
  } else {
    // Count characters for the minimum and UTF-8 bytes for the maximum.
    if (password.length < minimumPasswordLength) {
      errors.push(
        `Password must be at least ${minimumPasswordLength} characters.`,
      );
    }
    if (Buffer.byteLength(password, "utf8") > maximumPasswordBytes) {
      errors.push(
        `Password must be ${maximumPasswordBytes} UTF-8 bytes or less.`,
      );
    }
  }

  return errors;
}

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

// Signup endpoint: create a new account with a hashed password.
app.post("/api/auth/signup", async (request, response) => {
  try {
    // The server only starts after the database connects, but stay safe.
    if (!usersCollection) {
      return response.status(503).json({
        message: "Database is not ready. Please try again.",
      });
    }

    const body = request.body || {};

    // Only accept text values, then trim name and normalize email.
    const name = typeof body.name === "string" ? body.name.trim() : "";
    const email =
      typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
    const password = typeof body.password === "string" ? body.password : "";

    const validationErrors = validateSignupInput(name, email, password);
    if (validationErrors.length > 0) {
      return response.status(400).json({
        message: "Invalid signup details.",
        errors: validationErrors,
      });
    }

    // Check first so the user gets a clear duplicate message.
    const existingUser = await usersCollection.findOne({ email });
    if (existingUser) {
      return response.status(409).json({
        message: "An account with this email already exists.",
      });
    }

    // Hash the password with bcrypt. The plain password is never stored or logged.
    const passwordHash = await bcrypt.hash(password, saltRounds);

    const newUser = {
      name,
      email,
      passwordHash,
      createdAt: new Date(),
    };

    const insertResult = await usersCollection.insertOne(newUser);

    // Send back safe user information only, never the password hash.
    response.status(201).json({
      message: "Account created successfully.",
      user: {
        id: insertResult.insertedId.toString(),
        name: newUser.name,
        email: newUser.email,
        createdAt: newUser.createdAt.toISOString(),
      },
    });
  } catch (error) {
    // Two signups at the same time can still hit the unique email index.
    if (error && error.code === 11000) {
      return response.status(409).json({
        message: "An account with this email already exists.",
      });
    }

    // Log the reason only, never passwords or password hashes.
    console.error("Signup failed:", error.message);
    response.status(500).json({
      message: "Something went wrong. Please try again.",
    });
  }
});

// Return JSON instead of HTML when a request body is not valid JSON.
app.use((error, request, response, next) => {
  if (error.type === "entity.parse.failed") {
    return response.status(400).json({
      message: "Request body must be valid JSON.",
    });
  }

  console.error("Unexpected error:", error.message);
  response.status(500).json({
    message: "Something went wrong. Please try again.",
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

    // One account per email, enforced by the database itself.
    await usersCollection.createIndex({ email: 1 }, { unique: true });

    app.listen(port, () => {
      console.log(`Server is running on http://localhost:${port}`);
      console.log(`Connected to database: ${databaseName}`);
    });
  } catch (error) {
    database = null;
    console.error("Failed to connect to MongoDB:", error.message);

    // Give a clear hint when the problem is a wrong username or password.
    if (
      error.message.includes("bad auth") ||
      error.message.includes("authentication failed")
    ) {
      console.error(
        "Check the MongoDB username and password in MONGODB_URI inside .env.",
      );
    }

    console.error(`Retrying in ${retryDelayMs / 1000} seconds...`);
    await mongoClient.close().catch(() => {});
    setTimeout(startServer, retryDelayMs);
  }
}

startServer();
