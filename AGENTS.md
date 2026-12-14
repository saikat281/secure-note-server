# AGENTS.md

## Project Purpose

Secure Note is a small full-stack learning project. Users create an account, log in, and manage private notes. Security is the main topic: passwords are hashed with bcrypt, notes/sharing use RSA, and classical Diffie-Hellman will be added later.

This repository is the backend only. All backend APIs live in `index.js`.

## Technology Stack

- Node.js with ES modules (`"type": "module"`).
- Express 5, `cors`, `dotenv`, `express.json()`.
- MongoDB via the native `mongodb` driver (no Mongoose).
- `express-session` + `connect-mongo` for database-backed login sessions.
- `bcrypt` for password hashing.
- Node built-in `node:crypto` for RSA (`rsa.js`).
- Scripts: `npm start` (node), `npm run dev` (node --watch). `nodemon` is installed but unused.

## Folder Structure

```
secure-note-server/
  index.js          # server setup, database connection, all API routes
  rsa.js            # RSA key generation, encrypt and decrypt helpers
  dh.js             # classical Diffie-Hellman helpers (modp14)
  package.json
  .env              # real local secrets (gitignored, never edit or expose)
  .env.example      # example environment values
  .gitignore        # ignores .env and node_modules
  AGENTS.md
```

Keep this layout small. Do not add new files unless truly necessary.

## Implemented Phases

1. **Server foundation** - Express, CORS allow-list, JSON body parsing, MongoDB connection with retry every 5 seconds, health endpoint.
2. **Manual signup** - `bcrypt` hashing with 12 salt rounds, unique email index, safe user response.
3. **Login and sessions** - session cookie in MongoDB, CSRF token, login rate limit, `/me` and logout.
4. **Notes CRUD** - create, list, read, update, delete notes owned by the logged-in user.
5. **Core RSA** - `rsa.js` key generation (2048-bit, PEM) and RSA-OAEP/SHA-256 encrypt/decrypt.
6. **RSA key management backend** - generate a key pair per user, store only the public key, return the private key once.
7. **B08.1 Core classical DH** - `dh.js` with `generateDHKeys()` and `computeSharedSecret()` using the standard modp14 (2048-bit) group, Base64 keys and secrets, peer key validation.

## API Endpoints

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| GET | `/` | no | API running check |
| GET | `/api/health` | no | Status plus database state |
| POST | `/api/auth/signup` | no | Create account (201, 400, 409) |
| POST | `/api/auth/login` | no | Log in, start session (200, 400, 401, 429) |
| GET | `/api/auth/me` | session | Current user and CSRF token |
| POST | `/api/auth/logout` | CSRF | Destroy session and clear cookie |
| POST | `/api/rsa/generate-keys` | session + origin + CSRF | Create RSA pair, private key returned once (201, 409) |
| GET | `/api/rsa/public-key` | session | Current user's public key (404 with `hasKey: false` if none) |
| POST | `/api/notes` | session + origin + CSRF | Create note |
| GET | `/api/notes` | session | List own notes, newest update first |
| GET | `/api/notes/:id` | session | Read one own note |
| PATCH | `/api/notes/:id` | session + origin + CSRF | Update title/content of own note |
| DELETE | `/api/notes/:id` | session + origin + CSRF | Delete own note |

State-changing browser routes also use `checkTrustedOrigin` where noted. Invalid JSON returns a JSON 400 from the final error handler.

## Database Collections

Database: `secureNote` by default (`DB_NAME` overrides it).

- `users` - `name`, `email` (lowercase, unique index), `passwordHash`, `createdAt`, optional `rsaPublicKey`, optional `rsaKeyCreatedAt`.
- `notes` - `ownerId`, `title`, `content`, `createdAt`, `updatedAt`; index on `ownerId, updatedAt`.
- `sharedNotes` - reserved, not used yet.
- `sessions` - managed by `connect-mongo`.

Only the public RSA key is stored. Private keys are never saved, logged or returned by any other endpoint.

## Authentication and Security Rules

- Passwords: bcrypt, 12 salt rounds, at least 8 characters and at most 72 UTF-8 bytes. Never store, log or return passwords or hashes.
- Email is trimmed and lowercased before saving and comparing; duplicates return 409.
- Sessions: 24-hour lifetime, `httpOnly`, `sameSite: "lax"`, `secure` in production, stored in MongoDB. Session id is regenerated after login; only `userId` and `csrfToken` are stored.
- CSRF: state-changing routes compare the `x-csrf-token` header with the session token using `crypto.timingSafeEqual`.
- CORS: only `CLIENT_URL` plus localhost/127.0.0.1 on the server port; credentials allowed.
- Origin check blocks untrusted browser origins; requests without an Origin header are allowed.
- Login rate limit: 5 failed attempts per IP + email per 15 minutes, kept in memory (resets on restart, single process only).
- Notes are always filtered by `ownerId` from the session, never from the request body.
- The server refuses to start without `MONGODB_URI` or `SESSION_SECRET`.
- Never expose or overwrite environment secrets. `.env.example` should contain placeholders only; replace any real credentials found there.
- The only allowed security algorithms are bcrypt hashing, RSA and classical Diffie-Hellman. No ECDH, no JWT, no Better Auth, no Firebase, no Mongoose.
- Diffie-Hellman always uses the standardized modp14 (2048-bit) group. Keys and shared secrets are Base64 text. Private keys and shared secrets are never logged or stored.

## Current Status and Next Phase

All backend phases above are implemented and manually tested (signup, duplicate email, login, sessions, notes CRUD, RSA key generation with 401/403/409 and concurrency checks, classical DH). No automated tests.

**B08.1 (completed):** `dh.js` created. `generateDHKeys()` uses `crypto.getDiffieHellman("modp14")`, calls `generateKeys()` and returns Base64 `publicKey`/`privateKey`. `computeSharedSecret(privateKey, otherPublicKey)` validates Base64 text, checks the peer public key is exactly 256 bytes and not 0/1, then rebuilds the modp14 prime with `crypto.createDiffieHellman`, loads the private key with `setPrivateKey()` and returns `computeSecret()` as Base64. No other files changed; no new dependencies.

**B08.1 test results:** two temporary participants produced matching 256-byte secrets; different peers produced different secrets; empty, missing, non-Base64, wrong-length, all-zero, all-one and oversized peer keys were rejected with clear errors; invalid private keys were rejected; inputs were not modified. Private keys/secrets were never logged or saved (test run used a temporary script outside the repository).

**Blockers:** none.

**Next phase:** B08.2 - Diffie-Hellman key exchange backend (endpoints and storage rules), to be finalized before coding. No API, database or frontend changes for DH yet.

After every implementation phase, update this file with: completed phase, changed files, features, test results, blockers and the next phase. Do not paste full prompts or secrets.

## Coding Rules

- Write simple, beginner-friendly JavaScript (and JSX on the frontend).
- Use descriptive variable names and short comments for important logic.
- Prefer basic `async/await`, `if/else` and `try/catch`.
- Avoid advanced patterns, overengineering and unnecessary helper functions or abstractions.
- Avoid unnecessary files, folders and dependencies; reuse installed packages.
- Keep all backend APIs in `index.js`.
- Return clear status codes and safe JSON messages; use one generic message for login failures.
- Log error reasons only, never secrets or credentials.
