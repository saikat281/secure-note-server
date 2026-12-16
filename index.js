// Secure Note backend - Phase 1: Server Foundation
// Phase 2: Manual signup API
// Phase 3: Manual login and session management
// All backend APIs stay in this file for now.

import express from "express";
import cors from "cors";
import dns from "node:dns";
import crypto from "node:crypto";
import dotenv from "dotenv";
import bcrypt from "bcrypt";
import session from "express-session";
import MongoStore from "connect-mongo";
import { MongoClient, ObjectId } from "mongodb";
import { performance } from "node:perf_hooks";
import { generateRSAKeys, encryptMessage, decryptMessage } from "./rsa.js";
import { generateDHKeys, computeSharedSecret } from "./dh.js";

// Load values from .env without printing any secrets.
dotenv.config();

const app = express();

// Server and database settings.
const port = Number(process.env.PORT) || 5000;
const databaseName = process.env.DB_NAME || "secureNote";
const mongoUri = process.env.MONGODB_URI;
const clientUrl = process.env.CLIENT_URL || "http://localhost:3000";
const retryDelayMs = 5000;
const isProduction = process.env.NODE_ENV === "production";

// Browser origins that may call the API.
const allowedOrigins = [
  clientUrl,
  `http://localhost:${port}`,
  `http://127.0.0.1:${port}`,
];

// Session settings. The app must not start without a secret.
const sessionSecret = process.env.SESSION_SECRET;
const sessionCookieName = "secureNoteSession";
const sessionLifetimeMs = 24 * 60 * 60 * 1000; // 24 hours in milliseconds

if (!sessionSecret) {
  console.error("SESSION_SECRET is missing. Please add it to the .env file.");
  process.exit(1);
}

// Basic Express setup. Credentials let the browser store the session cookie.
// Only the allowed frontend origins receive CORS headers.
app.use(
  cors({
    origin(origin, callback) {
      // Requests without an Origin header (curl, mobile app) are allowed.
      if (!origin || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }
      return callback(null, false);
    },
    credentials: true,
  }),
);
app.use(express.json());

// Some local DNS proxies cannot answer SRV lookups used by mongodb+srv.
// Use public DNS only when the system resolver points to this computer.
const systemDnsServers = dns.getServers();
const onlyLoopbackDns = systemDnsServers.every(
  (server) => server === "127.0.0.1" || server === "::1",
);
if (mongoUri?.startsWith("mongodb+srv://") && onlyLoopbackDns) {
  dns.setServers(["1.1.1.1", "8.8.8.8"]);
}

// The session store needs the database connection string.
if (!mongoUri) {
  console.error("MONGODB_URI is missing. Please add it to the .env file.");
  process.exit(1);
}

// Sessions are saved in the same MongoDB database, so logins survive a restart.
const sessionStore = MongoStore.create({
  mongoUrl: mongoUri,
  dbName: databaseName,
  collectionName: "sessions",
  ttl: sessionLifetimeMs / 1000, // connect-mongo counts in seconds
});

// Cookie settings used by the session and by logout.
// Production notes:
// - Serve the API over HTTPS, otherwise browsers drop "secure" cookies.
// - Behind a proxy (Render, Railway, Nginx), also call app.set("trust proxy", 1)
//   so Express knows the original request was HTTPS.
// - sameSite "lax" stops the cookie being sent on cross-site POST requests,
//   which is our first basic defense against CSRF.
const sessionCookieSettings = {
  httpOnly: true, // Page JavaScript cannot read the cookie.
  secure: isProduction, // HTTPS only in production.
  sameSite: "lax",
  path: "/",
};

// Attach a login session to every request, read from the session cookie.
app.use(
  session({
    name: sessionCookieName,
    secret: sessionSecret,
    store: sessionStore,
    resave: false,
    saveUninitialized: false,
    cookie: {
      ...sessionCookieSettings,
      maxAge: sessionLifetimeMs,
    },
  }),
);

// These references are filled after the database connection succeeds.
let database;
let usersCollection;
let notesCollection;
let sharedNotesCollection;
let securityActivitiesCollection;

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

// Build the user object that is safe to send to the client.
function getSafeUser(user) {
  return {
    id: user._id.toString(),
    name: user.name,
    email: user.email,
    createdAt:
      user.createdAt instanceof Date
        ? user.createdAt.toISOString()
        : user.createdAt,
  };
}

// Create a random token that the frontend must send back on state changes.
function createCsrfToken() {
  return crypto.randomBytes(32).toString("hex");
}

// Basic CSRF check: compare the header with the token stored in the session.
function checkCsrfToken(request, response, next) {
  const sessionToken = request.session ? request.session.csrfToken : null;
  const requestToken = request.get("x-csrf-token");

  if (
    typeof sessionToken !== "string" ||
    typeof requestToken !== "string" ||
    sessionToken.length !== requestToken.length
  ) {
    return response.status(403).json({
      message: "Invalid or missing CSRF token.",
    });
  }

  const sameToken = crypto.timingSafeEqual(
    Buffer.from(sessionToken),
    Buffer.from(requestToken),
  );

  if (!sameToken) {
    return response.status(403).json({
      message: "Invalid or missing CSRF token.",
    });
  }

  next();
}

// Block state-changing browser requests from origins we do not trust.
// A request without an Origin header (curl, mobile app) is allowed.
function checkTrustedOrigin(request, response, next) {
  const origin = request.get("origin");
  if (origin && !allowedOrigins.includes(origin)) {
    return response.status(403).json({
      message: "Blocked cross-site request.",
    });
  }

  next();
}

// Simple login rate limit kept in memory.
// It resets when the server restarts and is shared by only this process.
const loginAttemptWindowMs = 15 * 60 * 1000; // 15 minutes
const maximumLoginAttempts = 5;
const loginAttempts = new Map();

function getLoginAttemptKey(request, email) {
  return `${request.ip}|${email}`;
}

function isLoginRateLimited(attemptKey) {
  const record = loginAttempts.get(attemptKey);
  if (!record) {
    return false;
  }

  // Forget old records so the window starts again.
  if (Date.now() - record.firstAttemptAt > loginAttemptWindowMs) {
    loginAttempts.delete(attemptKey);
    return false;
  }

  return record.count >= maximumLoginAttempts;
}

function recordFailedLogin(attemptKey) {
  const record = loginAttempts.get(attemptKey);
  if (!record || Date.now() - record.firstAttemptAt > loginAttemptWindowMs) {
    loginAttempts.set(attemptKey, { count: 1, firstAttemptAt: Date.now() });
    return;
  }

  record.count += 1;
}

// One correct login clears the failed attempts for that email and IP.
function clearLoginAttempts(attemptKey) {
  loginAttempts.delete(attemptKey);
}

// Reusable middleware that only lets logged-in users continue.
async function requireAuth(request, response, next) {
  try {
    if (!usersCollection) {
      return response.status(503).json({
        message: "Database is not ready. Please try again.",
      });
    }

    const userId = request.session ? request.session.userId : null;
    if (!userId || !ObjectId.isValid(userId)) {
      return response.status(401).json({
        message: "You must be logged in.",
      });
    }

    const user = await usersCollection.findOne({ _id: new ObjectId(userId) });
    if (!user) {
      // The account no longer exists, so remove the old session too.
      return request.session.destroy(() => {
        response.clearCookie(sessionCookieName, sessionCookieSettings);
        response.status(401).json({
          message: "You must be logged in.",
        });
      });
    }

    // Routes can use request.currentUser after this middleware.
    request.currentUser = user;
    next();
  } catch (error) {
    console.error("Auth check failed:", error.message);
    response.status(500).json({
      message: "Something went wrong. Please try again.",
    });
  }
}

// Save one security activity in the database.
// This function never throws, so a logging problem cannot break the main API.
async function recordSecurityActivity(
  userId,
  algorithm,
  operation,
  duration,
  status,
) {
  if (!securityActivitiesCollection) {
    return;
  }

  try {
    await securityActivitiesCollection.insertOne({
      userId,
      algorithm,
      operation,
      duration: Math.round(duration * 1000) / 1000, // keep milliseconds readable
      status,
      createdAt: new Date(),
    });
  } catch (error) {
    // Only log the short reason, never any secret data.
    console.error("Security activity recording failed:", error.message);
  }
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
    const hashStartTime = performance.now();
    const passwordHash = await bcrypt.hash(password, saltRounds);
    const hashDuration = performance.now() - hashStartTime;

    const newUser = {
      name,
      email,
      passwordHash,
      createdAt: new Date(),
    };

    const insertResult = await usersCollection.insertOne(newUser);

    // Record the hashing only after the account was created successfully.
    await recordSecurityActivity(
      insertResult.insertedId,
      "bcrypt",
      "hash-password",
      hashDuration,
      "success",
    );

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

// Login endpoint: check the password and start a new session.
app.post("/api/auth/login", checkTrustedOrigin, async (request, response) => {
  try {
    if (!usersCollection) {
      return response.status(503).json({
        message: "Database is not ready. Please try again.",
      });
    }

    const body = request.body || {};

    // Normalize the email the same way as signup, then check both fields.
    const email =
      typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
    const password = typeof body.password === "string" ? body.password : "";

    if (!email || !emailPattern.test(email) || !password) {
      return response.status(400).json({
        message: "Please enter a valid email and password.",
      });
    }

    // Stop repeated guessing from the same IP and email pair.
    const attemptKey = getLoginAttemptKey(request, email);
    if (isLoginRateLimited(attemptKey)) {
      response.set("Retry-After", String(loginAttemptWindowMs / 1000));
      return response.status(429).json({
        message: "Too many login attempts. Please try again later.",
      });
    }

    const user = await usersCollection.findOne({ email });

    // Only compare when the account exists and has a stored hash.
    let passwordMatches = false;
    if (user && typeof user.passwordHash === "string") {
      // Measure only the real bcrypt comparison.
      const verifyStartTime = performance.now();
      passwordMatches = await bcrypt.compare(password, user.passwordHash);
      const verifyDuration = performance.now() - verifyStartTime;

      // A wrong password is a real verification failure for this account.
      await recordSecurityActivity(
        user._id,
        "bcrypt",
        "verify-password",
        verifyDuration,
        passwordMatches ? "success" : "failed",
      );
    }

    // One generic message, so attackers cannot tell which part was wrong.
    if (!user || !passwordMatches) {
      recordFailedLogin(attemptKey);
      return response.status(401).json({
        message: "Invalid email or password.",
      });
    }

    clearLoginAttempts(attemptKey);

    // Create a fresh session id after login to prevent session fixation.
    request.session.regenerate((regenerateError) => {
      if (regenerateError) {
        console.error("Session regenerate failed:", regenerateError.message);
        return response.status(500).json({
          message: "Something went wrong. Please try again.",
        });
      }

      // Store only the user id in the session. Nothing secret goes here.
      request.session.userId = user._id.toString();
      request.session.csrfToken = createCsrfToken();

      request.session.save((saveError) => {
        if (saveError) {
          console.error("Session save failed:", saveError.message);
          return response.status(500).json({
            message: "Something went wrong. Please try again.",
          });
        }

        // Send safe user information plus the CSRF token for later requests.
        response.status(200).json({
          message: "Logged in successfully.",
          user: getSafeUser(user),
          csrfToken: request.session.csrfToken,
        });
      });
    });
  } catch (error) {
    // Log the reason only, never passwords or password hashes.
    console.error("Login failed:", error.message);
    response.status(500).json({
      message: "Something went wrong. Please try again.",
    });
  }
});

// Return the current user when a valid session exists.
app.get("/api/auth/me", requireAuth, (request, response) => {
  response.json({
    user: getSafeUser(request.currentUser),
    csrfToken: request.session.csrfToken,
  });
});

// Logout endpoint: destroy the session and remove its cookie.
app.post(
  "/api/auth/logout",
  checkTrustedOrigin,
  checkCsrfToken,
  (request, response) => {
    request.session.destroy((error) => {
      if (error) {
        console.error("Logout failed:", error.message);
        return response.status(500).json({
          message: "Something went wrong. Please try again.",
        });
      }

      response.clearCookie(sessionCookieName, sessionCookieSettings);
      response.json({
        message: "Logged out successfully.",
      });
    });
  },
);

// Generate an RSA key pair for the logged-in user.
// Only the public key is stored in MongoDB. The private key is returned once.
app.post(
  "/api/rsa/generate-keys",
  requireAuth,
  checkTrustedOrigin,
  checkCsrfToken,
  async (request, response) => {
    try {
      // Never let the browser or a proxy cache the private key response.
      response.set("Cache-Control", "no-store");

      if (!usersCollection) {
        return response.status(503).json({
          message: "Database is not ready. Please try again.",
        });
      }

      // If this user already has a key, do not make a new one.
      if (request.currentUser.rsaPublicKey) {
        return response.status(409).json({
          message: "An RSA key pair already exists for this account.",
        });
      }

      // Create a new 2048-bit RSA key pair.
      const keyStartTime = performance.now();
      let generatedKeys;
      try {
        generatedKeys = await generateRSAKeys();
      } catch (keyError) {
        // Record a real failed key generation, then let the outer catch reply.
        await recordSecurityActivity(
          request.currentUser._id,
          "RSA",
          "generate-keypair",
          performance.now() - keyStartTime,
          "failed",
        );
        throw keyError;
      }
      const keyDuration = performance.now() - keyStartTime;
      const keyCreatedAt = new Date();

      // Save only the public key. The filter also blocks concurrent overwrites.
      const updateResult = await usersCollection.updateOne(
        { _id: request.currentUser._id, rsaPublicKey: { $exists: false } },
        {
          $set: {
            rsaPublicKey: generatedKeys.publicKey,
            rsaKeyCreatedAt: keyCreatedAt,
          },
        },
      );

      // If another request saved a key first, tell the user clearly.
      if (updateResult.matchedCount === 0) {
        return response.status(409).json({
          message: "An RSA key pair already exists for this account.",
        });
      }

      // The key pair was generated and saved, so record the success.
      await recordSecurityActivity(
        request.currentUser._id,
        "RSA",
        "generate-keypair",
        keyDuration,
        "success",
      );

      // Return both keys only this one time. The private key is not stored.
      return response.status(201).json({
        message:
          "RSA key pair created. Save your private key now. It will not be shown again.",
        publicKey: generatedKeys.publicKey,
        privateKey: generatedKeys.privateKey,
        keyCreatedAt: keyCreatedAt.toISOString(),
      });
    } catch (error) {
      console.error("RSA key generation failed:", error.message);
      return response.status(500).json({
        message: "Something went wrong. Please try again.",
      });
    }
  },
);

// Return the logged-in user's public RSA key.
app.get("/api/rsa/public-key", requireAuth, async (request, response) => {
  try {
    if (!usersCollection) {
      return response.status(503).json({
        message: "Database is not ready. Please try again.",
      });
    }

    // If no key was created yet, send a clear message.
    if (!request.currentUser.rsaPublicKey) {
      return response.status(404).json({
        message: "No RSA public key found for this account.",
        hasKey: false,
      });
    }

    // Only public key information is returned here.
    return response.json({
      hasKey: true,
      publicKey: request.currentUser.rsaPublicKey,
      keyCreatedAt:
        request.currentUser.rsaKeyCreatedAt instanceof Date
          ? request.currentUser.rsaKeyCreatedAt.toISOString()
          : request.currentUser.rsaKeyCreatedAt,
    });
  } catch (error) {
    console.error("Public key lookup failed:", error.message);
    return response.status(500).json({
      message: "Something went wrong. Please try again.",
    });
  }
});

// Build the note object that is safe to send to the client.
function getNoteResponse(note) {
  return {
    id: note._id.toString(),
    ownerId: note.ownerId.toString(),
    title: note.title,
    content: note.content,
    createdAt:
      note.createdAt instanceof Date
        ? note.createdAt.toISOString()
        : note.createdAt,
    updatedAt:
      note.updatedAt instanceof Date
        ? note.updatedAt.toISOString()
        : note.updatedAt,
  };
}

// Notes have a short title and a larger content limit.
const maximumNoteTitleLength = 200;
const maximumNoteContentLength = 50000;

// Turn a shared note record into safe JSON for the sender or recipient.
function getSharedNoteResponse(sharedNote) {
  return {
    id: sharedNote._id.toString(),
    noteId: sharedNote.noteId.toString(),
    senderId: sharedNote.senderId.toString(),
    senderName: sharedNote.senderName,
    senderEmail: sharedNote.senderEmail,
    recipientId: sharedNote.recipientId.toString(),
    recipientName: sharedNote.recipientName,
    recipientEmail: sharedNote.recipientEmail,
    encryptedContent: sharedNote.encryptedContent,
    algorithm: sharedNote.algorithm,
    createdAt:
      sharedNote.createdAt instanceof Date
        ? sharedNote.createdAt.toISOString()
        : sharedNote.createdAt,
  };
}

// Create a new note for the logged-in user.
app.post(
  "/api/notes",
  requireAuth,
  checkTrustedOrigin,
  checkCsrfToken,
  async (request, response) => {
    try {
      if (!notesCollection) {
        return response.status(503).json({
          message: "Database is not ready. Please try again.",
        });
      }

      const body = request.body || {};

      // Only accept text values and remove extra spaces from the title.
      const title = typeof body.title === "string" ? body.title.trim() : "";
      const content = typeof body.content === "string" ? body.content : "";

      // Check the required note fields before saving.
      const validationErrors = [];
      if (!title) {
        validationErrors.push("Title is required.");
      } else if (title.length > maximumNoteTitleLength) {
        validationErrors.push(
          `Title must be ${maximumNoteTitleLength} characters or less.`,
        );
      }
      if (!content.trim()) {
        validationErrors.push("Content is required.");
      } else if (content.length > maximumNoteContentLength) {
        validationErrors.push(
          `Content must be ${maximumNoteContentLength} characters or less.`,
        );
      }

      if (validationErrors.length > 0) {
        return response.status(400).json({
          message: "Invalid note details.",
          errors: validationErrors,
        });
      }

      // The owner always comes from the session, never from the request body.
      const now = new Date();
      const newNote = {
        ownerId: request.currentUser._id,
        title,
        content,
        createdAt: now,
        updatedAt: now,
      };

      const insertResult = await notesCollection.insertOne(newNote);
      newNote._id = insertResult.insertedId;

      response.status(201).json({
        message: "Note created successfully.",
        note: getNoteResponse(newNote),
      });
    } catch (error) {
      console.error("Create note failed:", error.message);
      response.status(500).json({
        message: "Something went wrong. Please try again.",
      });
    }
  },
);

// List all notes that belong to the logged-in user.
app.get("/api/notes", requireAuth, async (request, response) => {
  try {
    if (!notesCollection) {
      return response.status(503).json({
        message: "Database is not ready. Please try again.",
      });
    }

    // Only the owner's notes are returned, newest updates first.
    const notes = await notesCollection
      .find({ ownerId: request.currentUser._id })
      .sort({ updatedAt: -1 })
      .toArray();

    response.json({
      notes: notes.map(getNoteResponse),
    });
  } catch (error) {
    console.error("List notes failed:", error.message);
    response.status(500).json({
      message: "Something went wrong. Please try again.",
    });
  }
});

// Return one note, but only when the logged-in user owns it.
app.get("/api/notes/:id", requireAuth, async (request, response) => {
  try {
    if (!notesCollection) {
      return response.status(503).json({
        message: "Database is not ready. Please try again.",
      });
    }

    const noteId = request.params.id;
    if (!ObjectId.isValid(noteId)) {
      return response.status(400).json({
        message: "Note ID is invalid.",
      });
    }

    const note = await notesCollection.findOne({
      _id: new ObjectId(noteId),
      ownerId: request.currentUser._id,
    });

    if (!note) {
      return response.status(404).json({
        message: "Note not found.",
      });
    }

    response.json({
      note: getNoteResponse(note),
    });
  } catch (error) {
    console.error("Get note failed:", error.message);
    response.status(500).json({
      message: "Something went wrong. Please try again.",
    });
  }
});

// Update the title and/or content of one note owned by the user.
app.patch(
  "/api/notes/:id",
  requireAuth,
  checkTrustedOrigin,
  checkCsrfToken,
  async (request, response) => {
    try {
      if (!notesCollection) {
        return response.status(503).json({
          message: "Database is not ready. Please try again.",
        });
      }

      const noteId = request.params.id;
      if (!ObjectId.isValid(noteId)) {
        return response.status(400).json({
          message: "Note ID is invalid.",
        });
      }

      const body = request.body || {};
      const changes = {};

      // Validate each field only when it was actually sent.
      if (body.title !== undefined) {
        const title = typeof body.title === "string" ? body.title.trim() : "";
        if (!title) {
          return response.status(400).json({
            message: "Title is required.",
          });
        }
        if (title.length > maximumNoteTitleLength) {
          return response.status(400).json({
            message: `Title must be ${maximumNoteTitleLength} characters or less.`,
          });
        }
        changes.title = title;
      }

      if (body.content !== undefined) {
        const content = typeof body.content === "string" ? body.content : "";
        if (!content.trim()) {
          return response.status(400).json({
            message: "Content is required.",
          });
        }
        if (content.length > maximumNoteContentLength) {
          return response.status(400).json({
            message: `Content must be ${maximumNoteContentLength} characters or less.`,
          });
        }
        changes.content = content;
      }

      // Nothing to change means the request is not useful.
      if (Object.keys(changes).length === 0) {
        return response.status(400).json({
          message: "Please provide a title or content to update.",
        });
      }

      changes.updatedAt = new Date();

      // The owner filter makes sure users cannot edit someone else's note.
      const updateResult = await notesCollection.findOneAndUpdate(
        {
          _id: new ObjectId(noteId),
          ownerId: request.currentUser._id,
        },
        { $set: changes },
        { returnDocument: "after" },
      );

      if (!updateResult) {
        return response.status(404).json({
          message: "Note not found.",
        });
      }

      response.json({
        message: "Note updated successfully.",
        note: getNoteResponse(updateResult),
      });
    } catch (error) {
      console.error("Update note failed:", error.message);
      response.status(500).json({
        message: "Something went wrong. Please try again.",
      });
    }
  },
);

// Delete one note owned by the user.
app.delete(
  "/api/notes/:id",
  requireAuth,
  checkTrustedOrigin,
  checkCsrfToken,
  async (request, response) => {
    try {
      if (!notesCollection) {
        return response.status(503).json({
          message: "Database is not ready. Please try again.",
        });
      }

      const noteId = request.params.id;
      if (!ObjectId.isValid(noteId)) {
        return response.status(400).json({
          message: "Note ID is invalid.",
        });
      }

      // The owner filter makes sure users cannot delete someone else's note.
      const deleteResult = await notesCollection.deleteOne({
        _id: new ObjectId(noteId),
        ownerId: request.currentUser._id,
      });

      if (deleteResult.deletedCount === 0) {
        return response.status(404).json({
          message: "Note not found.",
        });
      }

      response.json({
        message: "Note deleted successfully.",
      });
    } catch (error) {
      console.error("Delete note failed:", error.message);
      response.status(500).json({
        message: "Something went wrong. Please try again.",
      });
    }
  },
);

// Share one of your notes with another user by email.
app.post(
  "/api/notes/:id/share",
  requireAuth,
  checkTrustedOrigin,
  checkCsrfToken,
  async (request, response) => {
    try {
      if (!usersCollection || !notesCollection || !sharedNotesCollection) {
        return response.status(503).json({
          message: "Database is not ready. Please try again.",
        });
      }

      const noteId = request.params.id;

      // Make sure the note id is a valid MongoDB id.
      if (!ObjectId.isValid(noteId)) {
        return response.status(400).json({
          message: "Invalid note id.",
        });
      }

      const body = request.body || {};
      const recipientEmail =
        typeof body.recipientEmail === "string"
          ? body.recipientEmail.trim().toLowerCase()
          : "";

      // The sender must choose a recipient by email.
      if (!recipientEmail || !emailPattern.test(recipientEmail)) {
        return response.status(400).json({
          message: "Please enter a valid recipient email.",
        });
      }

      // Do not allow sharing a note with yourself.
      if (recipientEmail === request.currentUser.email) {
        return response.status(400).json({
          message: "You cannot share a note with yourself.",
        });
      }

      // Only the owner can share this note.
      const note = await notesCollection.findOne({
        _id: new ObjectId(noteId),
        ownerId: request.currentUser._id,
      });

      if (!note) {
        return response.status(404).json({
          message: "Note not found.",
        });
      }

      // Find the person who will receive the shared note.
      const recipientUser = await usersCollection.findOne({
        email: recipientEmail,
      });

      if (!recipientUser) {
        return response.status(404).json({
          message: "Recipient not found.",
        });
      }

      // The recipient needs a public key so we can encrypt the note.
      if (!recipientUser.rsaPublicKey) {
        return response.status(400).json({
          message: "Recipient has not created an RSA public key yet.",
        });
      }

      // Put the title and content together as one JSON string.
      // This is the snapshot that will be encrypted.
      const notePayload = JSON.stringify({
        title: note.title,
        content: note.content,
      });

      // RSA has a size limit, so we check the full JSON payload size.
      const payloadByteLength = Buffer.byteLength(notePayload, "utf8");
      if (payloadByteLength > 190) {
        return response.status(400).json({
          message:
            "This note is too large to share with RSA. The full note JSON must be 190 UTF-8 bytes or less.",
        });
      }

      // Encrypt the note snapshot with the recipient's public key.
      const encryptStartTime = performance.now();
      let encryptedContent;
      try {
        encryptedContent = encryptMessage(
          notePayload,
          recipientUser.rsaPublicKey,
        );
      } catch (encryptError) {
        // Record a real failed encryption, then let the outer catch reply.
        await recordSecurityActivity(
          request.currentUser._id,
          "RSA",
          "encrypt-note",
          performance.now() - encryptStartTime,
          "failed",
        );
        throw encryptError;
      }
      const encryptDuration = performance.now() - encryptStartTime;

      // Save only the encrypted snapshot and sharing details.
      const sharedNote = {
        noteId: note._id,
        senderId: request.currentUser._id,
        recipientId: recipientUser._id,
        encryptedContent: encryptedContent,
        algorithm: "RSA-OAEP-SHA-256",
        createdAt: new Date(),
      };

      const insertResult = await sharedNotesCollection.insertOne(sharedNote);

      // The encryption really ran, so record its measured duration.
      await recordSecurityActivity(
        request.currentUser._id,
        "RSA",
        "encrypt-note",
        encryptDuration,
        "success",
      );

      return response.status(201).json({
        message: "Note shared successfully.",
        sharedNote: {
          id: insertResult.insertedId.toString(),
          noteId: sharedNote.noteId.toString(),
          senderId: sharedNote.senderId.toString(),
          senderEmail: request.currentUser.email,
          recipientId: sharedNote.recipientId.toString(),
          recipientName: recipientUser.name,
          recipientEmail: recipientUser.email,
          algorithm: sharedNote.algorithm,
          createdAt: sharedNote.createdAt.toISOString(),
        },
      });
    } catch (error) {
      // Log only a simple reason, never note content or keys.
      console.error("Share note failed:", error.message);
      return response.status(500).json({
        message: "Something went wrong. Please try again.",
      });
    }
  },
);

// Show notes that the logged-in user has shared with others.
app.get("/api/shared-notes/sent", requireAuth, async (request, response) => {
  try {
    if (!sharedNotesCollection || !usersCollection) {
      return response.status(503).json({
        message: "Database is not ready. Please try again.",
      });
    }

    // Only get notes sent by the current user, newest first.
    const sharedNotes = await sharedNotesCollection
      .find({ senderId: request.currentUser._id })
      .sort({ createdAt: -1 })
      .toArray();

    const safeSharedNotes = [];

    // Add safe recipient details for each shared note.
    for (const sharedNote of sharedNotes) {
      const recipientUser = await usersCollection.findOne({
        _id: sharedNote.recipientId,
      });

      sharedNote.senderName = request.currentUser.name;
      sharedNote.senderEmail = request.currentUser.email;
      sharedNote.recipientName = recipientUser ? recipientUser.name : "Unknown";
      sharedNote.recipientEmail = recipientUser
        ? recipientUser.email
        : "Unknown";

      safeSharedNotes.push(getSharedNoteResponse(sharedNote));
    }

    return response.json({
      sharedNotes: safeSharedNotes,
    });
  } catch (error) {
    console.error("List sent shared notes failed:", error.message);
    return response.status(500).json({
      message: "Something went wrong. Please try again.",
    });
  }
});

// Show notes that other users have shared with the logged-in user.
app.get(
  "/api/shared-notes/received",
  requireAuth,
  async (request, response) => {
    try {
      if (!sharedNotesCollection || !usersCollection) {
        return response.status(503).json({
          message: "Database is not ready. Please try again.",
        });
      }

      // Only get notes received by the current user, newest first.
      const sharedNotes = await sharedNotesCollection
        .find({ recipientId: request.currentUser._id })
        .sort({ createdAt: -1 })
        .toArray();

      const safeSharedNotes = [];

      // Add safe sender details for each shared note.
      for (const sharedNote of sharedNotes) {
        const senderUser = await usersCollection.findOne({
          _id: sharedNote.senderId,
        });

        sharedNote.senderName = senderUser ? senderUser.name : "Unknown";
        sharedNote.senderEmail = senderUser ? senderUser.email : "Unknown";
        sharedNote.recipientName = request.currentUser.name;
        sharedNote.recipientEmail = request.currentUser.email;

        safeSharedNotes.push(getSharedNoteResponse(sharedNote));
      }

      return response.json({
        sharedNotes: safeSharedNotes,
      });
    } catch (error) {
      console.error("List received shared notes failed:", error.message);
      return response.status(500).json({
        message: "Something went wrong. Please try again.",
      });
    }
  },
);

// Decrypt a shared note for the intended recipient.
app.post(
  "/api/shared-notes/:id/decrypt",
  requireAuth,
  checkTrustedOrigin,
  checkCsrfToken,
  async (request, response) => {
    try {
      // Never let the browser or a proxy cache private key or decrypted data.
      response.set("Cache-Control", "no-store");

      if (!sharedNotesCollection) {
        return response.status(503).json({
          message: "Database is not ready. Please try again.",
        });
      }

      const sharedNoteId = request.params.id;

      // Make sure the shared note id is valid.
      if (!ObjectId.isValid(sharedNoteId)) {
        return response.status(400).json({
          message: "Invalid shared note id.",
        });
      }

      const body = request.body || {};
      const privateKey =
        typeof body.privateKey === "string" ? body.privateKey : "";

      // The recipient must provide their private key.
      if (!privateKey.trim()) {
        return response.status(400).json({
          message: "Private key is required.",
        });
      }

      // Only the intended recipient can read this shared note.
      const sharedNote = await sharedNotesCollection.findOne({
        _id: new ObjectId(sharedNoteId),
        recipientId: request.currentUser._id,
      });

      if (!sharedNote) {
        return response.status(404).json({
          message: "Shared note not found.",
        });
      }

      // The recipient must have a public key on their account.
      if (!request.currentUser.rsaPublicKey) {
        return response.status(400).json({
          message: "No RSA public key found for this account.",
        });
      }

      // Check that the private key is valid and matches the saved public key.
      let publicKeyFromPrivateKey = "";
      try {
        const privateKeyObject = crypto.createPrivateKey(privateKey);
        const publicKeyObject = crypto.createPublicKey(privateKeyObject);
        publicKeyFromPrivateKey = publicKeyObject.export({
          type: "spki",
          format: "pem",
        });
      } catch (error) {
        return response.status(400).json({
          message: "Invalid private key.",
        });
      }

      // Compare the derived public key with the stored public key.
      const storedPublicKeyObject = crypto.createPublicKey(
        request.currentUser.rsaPublicKey,
      );
      const storedPublicKey = storedPublicKeyObject.export({
        type: "spki",
        format: "pem",
      });

      if (publicKeyFromPrivateKey !== storedPublicKey) {
        return response.status(400).json({
          message: "This private key does not match your saved public key.",
        });
      }

      // Decrypt the stored ciphertext using the recipient's private key.
      let decryptedText = "";
      const decryptStartTime = performance.now();
      try {
        decryptedText = decryptMessage(sharedNote.encryptedContent, privateKey);
      } catch (error) {
        // Record the real failed decryption attempt.
        await recordSecurityActivity(
          request.currentUser._id,
          "RSA",
          "decrypt-note",
          performance.now() - decryptStartTime,
          "failed",
        );
        return response.status(400).json({
          message: "Could not decrypt this shared note. Check the private key.",
        });
      }
      const decryptDuration = performance.now() - decryptStartTime;

      // Record the successful decryption after it really finished.
      await recordSecurityActivity(
        request.currentUser._id,
        "RSA",
        "decrypt-note",
        decryptDuration,
        "success",
      );

      // Turn the decrypted JSON text back into a note object.
      let decryptedNote = null;
      try {
        decryptedNote = JSON.parse(decryptedText);
      } catch (error) {
        return response.status(400).json({
          message: "Decrypted data is not valid note content.",
        });
      }

      // Make sure the decrypted data has the expected fields.
      if (
        !decryptedNote ||
        typeof decryptedNote.title !== "string" ||
        typeof decryptedNote.content !== "string"
      ) {
        return response.status(400).json({
          message: "Decrypted data is not valid note content.",
        });
      }

      // Return the decrypted note. We do not store it.
      return response.json({
        message: "Shared note decrypted successfully.",
        sharedNoteId: sharedNote._id.toString(),
        note: {
          title: decryptedNote.title,
          content: decryptedNote.content,
        },
      });
    } catch (error) {
      // Log only a simple reason, never private keys or decrypted content.
      console.error("Decrypt shared note failed:", error.message);
      return response.status(500).json({
        message: "Something went wrong. Please try again.",
      });
    }
  },
);

// Return the current user's recent security activities, newest first.
app.get("/api/security/activities", requireAuth, async (request, response) => {
  try {
    if (!securityActivitiesCollection) {
      return response.status(503).json({
        message: "Database is not ready. Please try again.",
      });
    }

    // The user id comes from the session, never from the request.
    const activities = await securityActivitiesCollection
      .find({ userId: request.currentUser._id })
      .sort({ createdAt: -1 })
      .limit(100)
      .toArray();

    return response.json({
      activities: activities.map((activity) => ({
        id: activity._id.toString(),
        algorithm: activity.algorithm,
        operation: activity.operation,
        duration: activity.duration,
        status: activity.status,
        createdAt:
          activity.createdAt instanceof Date
            ? activity.createdAt.toISOString()
            : activity.createdAt,
      })),
    });
  } catch (error) {
    console.error("List security activities failed:", error.message);
    return response.status(500).json({
      message: "Something went wrong. Please try again.",
    });
  }
});

// Clear only the current user's security activity history.
app.delete(
  "/api/security/activities",
  requireAuth,
  checkTrustedOrigin,
  checkCsrfToken,
  async (request, response) => {
    try {
      if (!securityActivitiesCollection) {
        return response.status(503).json({
          message: "Database is not ready. Please try again.",
        });
      }

      // The filter uses the session user id, so other histories stay safe.
      const deleteResult = await securityActivitiesCollection.deleteMany({
        userId: request.currentUser._id,
      });

      return response.json({
        message: "Security activity history cleared.",
        deletedCount: deleteResult.deletedCount,
      });
    } catch (error) {
      console.error("Clear security activities failed:", error.message);
      return response.status(500).json({
        message: "Something went wrong. Please try again.",
      });
    }
  },
);

// Simple per-user limit for the expensive Security Lab operations.
// It is kept in memory and resets when the server restarts.
const labRequestWindowMs = 60 * 1000; // 1 minute
const maximumLabRequests = 30;
const labRequestCounts = new Map();

function checkLabRateLimit(request, response, next) {
  const userId = request.currentUser._id.toString();
  const record = labRequestCounts.get(userId);

  // Start a new counting window after the old one expires.
  if (!record || Date.now() - record.firstRequestAt > labRequestWindowMs) {
    labRequestCounts.set(userId, { count: 1, firstRequestAt: Date.now() });
    return next();
  }

  if (record.count >= maximumLabRequests) {
    response.set("Retry-After", String(labRequestWindowMs / 1000));
    return response.status(429).json({
      message: "Too many Security Lab requests. Please try again later.",
    });
  }

  record.count += 1;
  next();
}

// Accept only the 2048-bit RSA public keys this project uses.
function isSupportedRSAPublicKey(publicKey) {
  if (typeof publicKey !== "string" || publicKey.trim() === "") {
    return false;
  }

  try {
    const keyObject = crypto.createPublicKey(publicKey);
    return (
      keyObject.asymmetricKeyType === "rsa" &&
      keyObject.asymmetricKeyDetails.modulusLength === 2048
    );
  } catch (error) {
    return false;
  }
}

// Accept only the 2048-bit RSA private keys this project uses.
function isSupportedRSAPrivateKey(privateKey) {
  if (typeof privateKey !== "string" || privateKey.trim() === "") {
    return false;
  }

  try {
    const keyObject = crypto.createPrivateKey(privateKey);
    return (
      keyObject.asymmetricKeyType === "rsa" &&
      keyObject.asymmetricKeyDetails.modulusLength === 2048
    );
  } catch (error) {
    return false;
  }
}

// A bcrypt hash must use the cost (salt rounds) this project supports.
function isSupportedBcryptHash(hash) {
  if (typeof hash !== "string") {
    return false;
  }

  const match = /^\$2[aby]\$(\d{2})\$[./A-Za-z0-9]{53}$/.exec(hash.trim());
  return Boolean(match) && Number(match[1]) === saltRounds;
}

// A 2048-bit RSA ciphertext is exactly 256 bytes in Base64.
function isSupportedRSACiphertext(ciphertext) {
  if (typeof ciphertext !== "string" || ciphertext.trim() === "") {
    return false;
  }

  const cleanCiphertext = ciphertext.trim();
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(cleanCiphertext)) {
    return false;
  }

  return Buffer.from(cleanCiphertext, "base64").length === 256;
}

// Hash a sample password in the lab. Real account passwords are not used.
app.post(
  "/api/lab/hashing/hash",
  requireAuth,
  checkTrustedOrigin,
  checkCsrfToken,
  checkLabRateLimit,
  async (request, response) => {
    response.set("Cache-Control", "no-store");

    try {
      const body = request.body || {};
      const password = typeof body.password === "string" ? body.password : "";

      if (!password) {
        return response.status(400).json({
          message: "A sample password is required.",
        });
      }

      if (Buffer.byteLength(password, "utf8") > maximumPasswordBytes) {
        return response.status(400).json({
          message: `Sample password must be ${maximumPasswordBytes} UTF-8 bytes or less.`,
        });
      }

      const hashStartTime = performance.now();
      let hash;
      try {
        hash = await bcrypt.hash(password, saltRounds);
      } catch (hashError) {
        await recordSecurityActivity(
          request.currentUser._id,
          "bcrypt",
          "lab-hash-password",
          performance.now() - hashStartTime,
          "failed",
        );
        throw hashError;
      }
      const duration = performance.now() - hashStartTime;

      await recordSecurityActivity(
        request.currentUser._id,
        "bcrypt",
        "lab-hash-password",
        duration,
        "success",
      );

      return response.json({ hash, duration });
    } catch (error) {
      console.error("Lab hash failed:", error.message);
      return response.status(500).json({
        message: "Something went wrong. Please try again.",
      });
    }
  },
);

// Check a sample password against a bcrypt hash in the lab.
app.post(
  "/api/lab/hashing/verify",
  requireAuth,
  checkTrustedOrigin,
  checkCsrfToken,
  checkLabRateLimit,
  async (request, response) => {
    response.set("Cache-Control", "no-store");

    try {
      const body = request.body || {};
      const password = typeof body.password === "string" ? body.password : "";
      const hash = typeof body.hash === "string" ? body.hash.trim() : "";

      if (!password) {
        return response.status(400).json({
          message: "A sample password is required.",
        });
      }

      if (Buffer.byteLength(password, "utf8") > maximumPasswordBytes) {
        return response.status(400).json({
          message: `Sample password must be ${maximumPasswordBytes} UTF-8 bytes or less.`,
        });
      }

      if (!isSupportedBcryptHash(hash)) {
        return response.status(400).json({
          message: `Hash must be a bcrypt hash with cost ${saltRounds}.`,
        });
      }

      const verifyStartTime = performance.now();
      let matched;
      try {
        matched = await bcrypt.compare(password, hash);
      } catch (verifyError) {
        await recordSecurityActivity(
          request.currentUser._id,
          "bcrypt",
          "lab-verify-password",
          performance.now() - verifyStartTime,
          "failed",
        );
        throw verifyError;
      }
      const duration = performance.now() - verifyStartTime;

      // A wrong sample password is a real verification failure.
      await recordSecurityActivity(
        request.currentUser._id,
        "bcrypt",
        "lab-verify-password",
        duration,
        matched ? "success" : "failed",
      );

      return response.json({ matched, duration });
    } catch (error) {
      console.error("Lab verify failed:", error.message);
      return response.status(500).json({
        message: "Something went wrong. Please try again.",
      });
    }
  },
);

// Create temporary RSA keys for the lab. Account keys are not touched.
app.post(
  "/api/lab/rsa/generate-keys",
  requireAuth,
  checkTrustedOrigin,
  checkCsrfToken,
  checkLabRateLimit,
  async (request, response) => {
    response.set("Cache-Control", "no-store");

    try {
      const keyStartTime = performance.now();
      let generatedKeys;
      try {
        generatedKeys = await generateRSAKeys();
      } catch (keyError) {
        await recordSecurityActivity(
          request.currentUser._id,
          "RSA",
          "lab-generate-keypair",
          performance.now() - keyStartTime,
          "failed",
        );
        throw keyError;
      }
      const duration = performance.now() - keyStartTime;

      await recordSecurityActivity(
        request.currentUser._id,
        "RSA",
        "lab-generate-keypair",
        duration,
        "success",
      );

      return response.json({
        publicKey: generatedKeys.publicKey,
        privateKey: generatedKeys.privateKey,
        duration,
      });
    } catch (error) {
      console.error("Lab RSA key generation failed:", error.message);
      return response.status(500).json({
        message: "Something went wrong. Please try again.",
      });
    }
  },
);

// Encrypt a sample message with a supplied lab public key.
app.post(
  "/api/lab/rsa/encrypt",
  requireAuth,
  checkTrustedOrigin,
  checkCsrfToken,
  checkLabRateLimit,
  async (request, response) => {
    response.set("Cache-Control", "no-store");

    try {
      const body = request.body || {};
      const message = typeof body.message === "string" ? body.message : "";
      const publicKey =
        typeof body.publicKey === "string" ? body.publicKey.trim() : "";

      if (!message) {
        return response.status(400).json({
          message: "A sample message is required.",
        });
      }

      if (Buffer.byteLength(message, "utf8") > 190) {
        return response.status(400).json({
          message: "Sample message must be 190 UTF-8 bytes or less.",
        });
      }

      if (!isSupportedRSAPublicKey(publicKey)) {
        return response.status(400).json({
          message: "Public key must be a 2048-bit RSA PEM public key.",
        });
      }

      const encryptStartTime = performance.now();
      let ciphertext;
      try {
        ciphertext = encryptMessage(message, publicKey);
      } catch (encryptError) {
        await recordSecurityActivity(
          request.currentUser._id,
          "RSA",
          "lab-encrypt",
          performance.now() - encryptStartTime,
          "failed",
        );
        return response.status(400).json({
          message: "Could not encrypt with this public key.",
        });
      }
      const duration = performance.now() - encryptStartTime;

      await recordSecurityActivity(
        request.currentUser._id,
        "RSA",
        "lab-encrypt",
        duration,
        "success",
      );

      return response.json({ ciphertext, duration });
    } catch (error) {
      console.error("Lab RSA encrypt failed:", error.message);
      return response.status(500).json({
        message: "Something went wrong. Please try again.",
      });
    }
  },
);

// Decrypt a sample ciphertext with a supplied lab private key.
app.post(
  "/api/lab/rsa/decrypt",
  requireAuth,
  checkTrustedOrigin,
  checkCsrfToken,
  checkLabRateLimit,
  async (request, response) => {
    response.set("Cache-Control", "no-store");

    try {
      const body = request.body || {};
      const ciphertext =
        typeof body.ciphertext === "string" ? body.ciphertext.trim() : "";
      const privateKey =
        typeof body.privateKey === "string" ? body.privateKey.trim() : "";

      if (!isSupportedRSACiphertext(ciphertext)) {
        return response.status(400).json({
          message: "Ciphertext must be a 256-byte RSA ciphertext in Base64.",
        });
      }

      if (!isSupportedRSAPrivateKey(privateKey)) {
        return response.status(400).json({
          message: "Private key must be a 2048-bit RSA PEM private key.",
        });
      }

      const decryptStartTime = performance.now();
      let decryptedMessage;
      try {
        decryptedMessage = decryptMessage(ciphertext, privateKey);
      } catch (decryptError) {
        await recordSecurityActivity(
          request.currentUser._id,
          "RSA",
          "lab-decrypt",
          performance.now() - decryptStartTime,
          "failed",
        );
        return response.status(400).json({
          message: "Could not decrypt. Check the private key and ciphertext.",
        });
      }
      const duration = performance.now() - decryptStartTime;

      await recordSecurityActivity(
        request.currentUser._id,
        "RSA",
        "lab-decrypt",
        duration,
        "success",
      );

      return response.json({ decryptedMessage, duration });
    } catch (error) {
      console.error("Lab RSA decrypt failed:", error.message);
      return response.status(500).json({
        message: "Something went wrong. Please try again.",
      });
    }
  },
);

// Show a complete classical Diffie-Hellman exchange with temporary keys.
app.post(
  "/api/lab/dh/demonstrate",
  requireAuth,
  checkTrustedOrigin,
  checkCsrfToken,
  checkLabRateLimit,
  async (request, response) => {
    response.set("Cache-Control", "no-store");

    try {
      // Read the standard modp14 group values.
      const group = crypto.getDiffieHellman("modp14");
      const prime = group.getPrime();
      const generator = group.getGenerator();

      // Generate temporary keys for both demonstration participants.
      const aliceKeyStartTime = performance.now();
      let aliceKeys;
      try {
        aliceKeys = generateDHKeys();
      } catch (error) {
        await recordSecurityActivity(
          request.currentUser._id,
          "DH",
          "lab-generate-keypair",
          performance.now() - aliceKeyStartTime,
          "failed",
        );
        throw error;
      }
      const aliceKeyDuration = performance.now() - aliceKeyStartTime;
      await recordSecurityActivity(
        request.currentUser._id,
        "DH",
        "lab-generate-keypair",
        aliceKeyDuration,
        "success",
      );

      const bobKeyStartTime = performance.now();
      let bobKeys;
      try {
        bobKeys = generateDHKeys();
      } catch (error) {
        await recordSecurityActivity(
          request.currentUser._id,
          "DH",
          "lab-generate-keypair",
          performance.now() - bobKeyStartTime,
          "failed",
        );
        throw error;
      }
      const bobKeyDuration = performance.now() - bobKeyStartTime;
      await recordSecurityActivity(
        request.currentUser._id,
        "DH",
        "lab-generate-keypair",
        bobKeyDuration,
        "success",
      );

      // Alice uses her private key and Bob's public key.
      const aliceSecretStartTime = performance.now();
      let aliceSharedSecret;
      try {
        aliceSharedSecret = computeSharedSecret(
          aliceKeys.privateKey,
          bobKeys.publicKey,
        );
      } catch (error) {
        await recordSecurityActivity(
          request.currentUser._id,
          "DH",
          "lab-compute-shared-secret",
          performance.now() - aliceSecretStartTime,
          "failed",
        );
        throw error;
      }
      const aliceSecretDuration = performance.now() - aliceSecretStartTime;
      await recordSecurityActivity(
        request.currentUser._id,
        "DH",
        "lab-compute-shared-secret",
        aliceSecretDuration,
        "success",
      );

      // Bob uses his private key and Alice's public key.
      const bobSecretStartTime = performance.now();
      let bobSharedSecret;
      try {
        bobSharedSecret = computeSharedSecret(
          bobKeys.privateKey,
          aliceKeys.publicKey,
        );
      } catch (error) {
        await recordSecurityActivity(
          request.currentUser._id,
          "DH",
          "lab-compute-shared-secret",
          performance.now() - bobSecretStartTime,
          "failed",
        );
        throw error;
      }
      const bobSecretDuration = performance.now() - bobSecretStartTime;
      await recordSecurityActivity(
        request.currentUser._id,
        "DH",
        "lab-compute-shared-secret",
        bobSecretDuration,
        "success",
      );

      // Both sides must always calculate the same secret.
      const secretsMatch = aliceSharedSecret === bobSharedSecret;

      return response.json({
        algorithm: "Diffie-Hellman",
        group: "modp14",
        keySizeBits: prime.length * 8,
        encoding: "base64",
        prime: prime.toString("base64"),
        generator: generator.toString("base64"),
        alice: {
          publicKey: aliceKeys.publicKey,
          privateKey: aliceKeys.privateKey,
          sharedSecret: aliceSharedSecret,
        },
        bob: {
          publicKey: bobKeys.publicKey,
          privateKey: bobKeys.privateKey,
          sharedSecret: bobSharedSecret,
        },
        secretsMatch,
        durations: {
          aliceKeyGenerationMs: aliceKeyDuration,
          bobKeyGenerationMs: bobKeyDuration,
          aliceSecretComputationMs: aliceSecretDuration,
          bobSecretComputationMs: bobSecretDuration,
        },
      });
    } catch (error) {
      console.error("Lab DH demonstration failed:", error.message);
      return response.status(500).json({
        message: "Something went wrong. Please try again.",
      });
    }
  },
);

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
    securityActivitiesCollection = database.collection("securityActivities");

    // One account per email, enforced by the database itself.
    await usersCollection.createIndex({ email: 1 }, { unique: true });

    // Looking up a user's notes is faster with this index.
    await notesCollection.createIndex({ ownerId: 1, updatedAt: -1 });

    // These indexes make shared note lookups faster.
    await sharedNotesCollection.createIndex({ senderId: 1, createdAt: -1 });
    await sharedNotesCollection.createIndex({ recipientId: 1, createdAt: -1 });

    // Activities are always read per user, newest first.
    await securityActivitiesCollection.createIndex({
      userId: 1,
      createdAt: -1,
    });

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
