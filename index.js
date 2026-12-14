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
import { generateRSAKeys } from "./rsa.js";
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
let dhExchangesCollection;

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
      passwordMatches = await bcrypt.compare(password, user.passwordHash);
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
app.post("/api/auth/logout", checkCsrfToken, (request, response) => {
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
});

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
      const generatedKeys = await generateRSAKeys();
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

// Build the exchange object that is safe to send to the client.
function getExchangeResponse(exchange) {
  return {
    id: exchange._id.toString(),
    initiatorId: exchange.initiatorId.toString(),
    initiatorPublicKey: exchange.initiatorPublicKey,
    recipientId: exchange.recipientId.toString(),
    recipientPublicKey: exchange.recipientPublicKey,
    status: exchange.status,
    createdAt:
      exchange.createdAt instanceof Date
        ? exchange.createdAt.toISOString()
        : exchange.createdAt,
    acceptedAt:
      exchange.acceptedAt instanceof Date
        ? exchange.acceptedAt.toISOString()
        : exchange.acceptedAt,
  };
}

// DH keys use the standard modp14 group, so public keys are 256 bytes.
const dhKeyBytes = 256;
const base64KeyPattern = /^[A-Za-z0-9+/]+={0,2}$/;

// Check a Base64 key text and return a friendly error, or null when it is fine.
function checkBase64Key(keyText, label) {
  if (typeof keyText !== "string" || keyText.trim() === "") {
    return `${label} must be a non-empty Base64 string.`;
  }

  if (!base64KeyPattern.test(keyText.trim())) {
    return `${label} must be valid Base64 text.`;
  }

  const keyBuffer = Buffer.from(keyText.trim(), "base64");
  if (keyBuffer.length === 0 || keyBuffer.length > dhKeyBytes) {
    return `${label} must be 1 to ${dhKeyBytes} bytes.`;
  }

  return null;
}

// Check that a public key is a safe modp14 value (between 2 and prime - 2).
function checkDHPublicKey(publicKey) {
  const formatError = checkBase64Key(publicKey, "Public key");
  if (formatError) {
    return formatError;
  }

  const keyBuffer = Buffer.from(publicKey.trim(), "base64");
  if (keyBuffer.length !== dhKeyBytes) {
    return `Public key must be ${dhKeyBytes} bytes.`;
  }

  // BigInt lets us compare these very large numbers safely.
  const primeBuffer = crypto.getDiffieHellman("modp14").getPrime();
  const keyNumber = BigInt("0x" + keyBuffer.toString("hex"));
  const primeNumber = BigInt("0x" + primeBuffer.toString("hex"));
  if (keyNumber <= BigInt(1) || keyNumber >= primeNumber - BigInt(1)) {
    return "Public key is not a valid Diffie-Hellman value.";
  }

  return null;
}

// Create a temporary DH key pair. The private key is returned once, never saved.
app.post(
  "/api/dh/generate-keys",
  requireAuth,
  checkTrustedOrigin,
  checkCsrfToken,
  (request, response) => {
    // Never let the browser or a proxy cache these keys.
    response.set("Cache-Control", "no-store");

    try {
      const generatedKeys = generateDHKeys();

      return response.status(201).json({
        message:
          "Diffie-Hellman keys created. Save your private key; it is not stored.",
        publicKey: generatedKeys.publicKey,
        privateKey: generatedKeys.privateKey,
      });
    } catch (error) {
      console.error("DH key generation failed:", error.message);
      return response.status(500).json({
        message: "Something went wrong. Please try again.",
      });
    }
  },
);

// Start a DH exchange with another user by email.
app.post(
  "/api/dh/exchanges",
  requireAuth,
  checkTrustedOrigin,
  checkCsrfToken,
  async (request, response) => {
    try {
      if (!dhExchangesCollection || !usersCollection) {
        return response.status(503).json({
          message: "Database is not ready. Please try again.",
        });
      }

      const body = request.body || {};

      // Only accept text values and normalize the email like login does.
      const recipientEmail =
        typeof body.recipientEmail === "string"
          ? body.recipientEmail.trim().toLowerCase()
          : "";
      const publicKey =
        typeof body.publicKey === "string" ? body.publicKey.trim() : "";

      if (!recipientEmail || !emailPattern.test(recipientEmail)) {
        return response.status(400).json({
          message: "Please enter a valid recipient email.",
        });
      }

      // The initiator's public key must be a real modp14 value.
      const publicKeyError = checkDHPublicKey(publicKey);
      if (publicKeyError) {
        return response.status(400).json({ message: publicKeyError });
      }

      const recipient = await usersCollection.findOne({
        email: recipientEmail,
      });
      if (!recipient) {
        return response.status(404).json({
          message: "No account found with this email.",
        });
      }

      // A user cannot start an exchange with themselves.
      if (recipient._id.equals(request.currentUser._id)) {
        return response.status(400).json({
          message: "You cannot start an exchange with yourself.",
        });
      }

      // Only public keys, ids, status and timestamps are saved.
      const now = new Date();
      const newExchange = {
        initiatorId: request.currentUser._id,
        initiatorPublicKey: publicKey,
        recipientId: recipient._id,
        recipientPublicKey: null,
        status: "pending",
        createdAt: now,
        acceptedAt: null,
      };

      const insertResult = await dhExchangesCollection.insertOne(newExchange);
      newExchange._id = insertResult.insertedId;

      return response.status(201).json({
        message: "Exchange request created.",
        exchange: getExchangeResponse(newExchange),
      });
    } catch (error) {
      console.error("Create DH exchange failed:", error.message);
      return response.status(500).json({
        message: "Something went wrong. Please try again.",
      });
    }
  },
);

// List all exchanges where the logged-in user is a participant.
app.get("/api/dh/exchanges", requireAuth, async (request, response) => {
  try {
    if (!dhExchangesCollection) {
      return response.status(503).json({
        message: "Database is not ready. Please try again.",
      });
    }

    const userId = request.currentUser._id;
    const exchanges = await dhExchangesCollection
      .find({ $or: [{ initiatorId: userId }, { recipientId: userId }] })
      .sort({ createdAt: -1 })
      .toArray();

    return response.json({
      exchanges: exchanges.map(getExchangeResponse),
    });
  } catch (error) {
    console.error("List DH exchanges failed:", error.message);
    return response.status(500).json({
      message: "Something went wrong. Please try again.",
    });
  }
});

// Only the intended recipient can accept and add their public key.
app.patch(
  "/api/dh/exchanges/:id/accept",
  requireAuth,
  checkTrustedOrigin,
  checkCsrfToken,
  async (request, response) => {
    try {
      if (!dhExchangesCollection) {
        return response.status(503).json({
          message: "Database is not ready. Please try again.",
        });
      }

      const exchangeId = request.params.id;
      if (!ObjectId.isValid(exchangeId)) {
        return response.status(400).json({
          message: "Exchange ID is invalid.",
        });
      }

      const body = request.body || {};
      const publicKey =
        typeof body.publicKey === "string" ? body.publicKey.trim() : "";

      const exchange = await dhExchangesCollection.findOne({
        _id: new ObjectId(exchangeId),
      });

      if (!exchange) {
        return response.status(404).json({
          message: "Exchange not found.",
        });
      }

      // The logged-in user must be the invited recipient.
      if (!exchange.recipientId.equals(request.currentUser._id)) {
        return response.status(403).json({
          message: "Only the intended recipient can accept this exchange.",
        });
      }

      if (exchange.status !== "pending") {
        return response.status(409).json({
          message: "This exchange has already been accepted.",
        });
      }

      const publicKeyError = checkDHPublicKey(publicKey);
      if (publicKeyError) {
        return response.status(400).json({ message: publicKeyError });
      }

      // The status filter blocks two accepts arriving at the same time.
      const updateResult = await dhExchangesCollection.findOneAndUpdate(
        {
          _id: new ObjectId(exchangeId),
          recipientId: request.currentUser._id,
          status: "pending",
        },
        {
          $set: {
            recipientPublicKey: publicKey,
            status: "accepted",
            acceptedAt: new Date(),
          },
        },
        { returnDocument: "after" },
      );

      if (!updateResult) {
        return response.status(409).json({
          message: "This exchange has already been accepted.",
        });
      }

      return response.json({
        message: "Exchange accepted.",
        exchange: getExchangeResponse(updateResult),
      });
    } catch (error) {
      console.error("Accept DH exchange failed:", error.message);
      return response.status(500).json({
        message: "Something went wrong. Please try again.",
      });
    }
  },
);

// Compute the shared secret from the participant's private key.
app.post(
  "/api/dh/exchanges/:id/compute-secret",
  requireAuth,
  checkTrustedOrigin,
  checkCsrfToken,
  async (request, response) => {
    // The shared secret is sensitive, so never cache this response.
    response.set("Cache-Control", "no-store");

    try {
      if (!dhExchangesCollection) {
        return response.status(503).json({
          message: "Database is not ready. Please try again.",
        });
      }

      const exchangeId = request.params.id;
      if (!ObjectId.isValid(exchangeId)) {
        return response.status(400).json({
          message: "Exchange ID is invalid.",
        });
      }

      const body = request.body || {};
      const privateKey =
        typeof body.privateKey === "string" ? body.privateKey.trim() : "";

      const privateKeyError = checkBase64Key(privateKey, "Private key");
      if (privateKeyError) {
        return response.status(400).json({ message: privateKeyError });
      }

      const exchange = await dhExchangesCollection.findOne({
        _id: new ObjectId(exchangeId),
      });

      if (!exchange) {
        return response.status(404).json({
          message: "Exchange not found.",
        });
      }

      const isInitiator = exchange.initiatorId.equals(request.currentUser._id);
      const isRecipient = exchange.recipientId.equals(request.currentUser._id);

      if (!isInitiator && !isRecipient) {
        return response.status(403).json({
          message: "You are not part of this exchange.",
        });
      }

      // Both sides must accept before any secret can be computed.
      if (exchange.status !== "accepted") {
        return response.status(409).json({
          message: "Exchange must be accepted before computing the secret.",
        });
      }

      const myPublicKey = isInitiator
        ? exchange.initiatorPublicKey
        : exchange.recipientPublicKey;
      const otherPublicKey = isInitiator
        ? exchange.recipientPublicKey
        : exchange.initiatorPublicKey;

      // Build the public key from the submitted private key.
      // It must match the key this user registered in the exchange.
      const prime = crypto.getDiffieHellman("modp14").getPrime();
      const dh = crypto.createDiffieHellman(prime);
      dh.setPrivateKey(Buffer.from(privateKey, "base64"));
      // generateKeys() keeps the loaded private key and builds its public key.
      dh.generateKeys();
      const derivedPublicKey = dh.getPublicKey().toString("base64");

      if (derivedPublicKey !== myPublicKey) {
        return response.status(400).json({
          message: "Private key does not match your registered public key.",
        });
      }

      let sharedSecret;
      try {
        sharedSecret = computeSharedSecret(privateKey, otherPublicKey);
      } catch (secretError) {
        // Do not show crypto internals to the client.
        return response.status(400).json({
          message:
            "Could not compute the shared secret. Check the private key and exchange keys.",
        });
      }

      // The secret is returned to the client only. It is never saved or logged.
      return response.json({
        message: "Shared secret computed successfully.",
        sharedSecret,
      });
    } catch (error) {
      console.error("Compute DH secret failed:", error.message);
      return response.status(500).json({
        message: "Something went wrong. Please try again.",
      });
    }
  },
);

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
    dhExchangesCollection = database.collection("dhExchanges");

    // One account per email, enforced by the database itself.
    await usersCollection.createIndex({ email: 1 }, { unique: true });

    // Looking up a user's notes is faster with this index.
    await notesCollection.createIndex({ ownerId: 1, updatedAt: -1 });

    // DH exchange lists are looked up by each participant.
    await dhExchangesCollection.createIndex({ initiatorId: 1, createdAt: -1 });
    await dhExchangesCollection.createIndex({ recipientId: 1, status: 1 });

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
