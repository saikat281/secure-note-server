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
8. **B08.2 Two-user DH exchange** - five protected DH APIs in `index.js`, the `dhExchanges` collection, private-key/public-key matching check and shared-secret computation for accepted exchanges.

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
| POST | `/api/dh/generate-keys` | session + origin + CSRF | Temporary DH pair; private key returned once, never stored |
| POST | `/api/dh/exchanges` | session + origin + CSRF | Start exchange with recipient email and initiator public key |
| GET | `/api/dh/exchanges` | session | List exchanges where the user is a participant |
| PATCH | `/api/dh/exchanges/:id/accept` | session + origin + CSRF | Recipient accepts and submits their public key |
| POST | `/api/dh/exchanges/:id/compute-secret` | session + origin + CSRF | Compute shared secret from own private key (accepted only) |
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
- `dhExchanges` - `initiatorId`, `initiatorPublicKey`, `recipientId`, `recipientPublicKey` (null until accepted), `status` (`pending` or `accepted`), `createdAt`, `acceptedAt`; indexes on `initiatorId, createdAt` and `recipientId, status`.
- `sessions` - managed by `connect-mongo`.

Only public RSA/DH keys are stored. Private DH keys and shared secrets are never saved, logged or returned by any endpoint except the request that created or computed them.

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
- DH exchanges start as `pending` and become `accepted` only when the intended recipient accepts. Only participants can list/compute, only accepted exchanges can compute, and the submitted private key must match the user's registered public key. Sensitive DH responses use `Cache-Control: no-store`.

## Current Status and Next Phase

All backend phases above are implemented and manually tested (signup, duplicate email, login, sessions, notes CRUD, RSA key generation with 401/403/409 and concurrency checks, classical DH, two-user DH exchange). No automated tests.

**B08.1 (completed):** `dh.js` created. `generateDHKeys()` uses `crypto.getDiffieHellman("modp14")`, calls `generateKeys()` and returns Base64 `publicKey`/`privateKey`. `computeSharedSecret(privateKey, otherPublicKey)` validates Base64 text, checks the peer public key is exactly 256 bytes and not 0/1, then rebuilds the modp14 prime with `crypto.createDiffieHellman`, loads the private key with `setPrivateKey()` and returns `computeSecret()` as Base64. No other files changed; no new dependencies.

**B08.1 test results:** two temporary participants produced matching 256-byte secrets; different peers produced different secrets; empty, missing, non-Base64, wrong-length, all-zero, all-one and oversized peer keys were rejected with clear errors; invalid private keys were rejected; inputs were not modified. Private keys/secrets were never logged or saved (test run used a temporary script outside the repository).

**B08.2 (completed):** added five DH exchange APIs to `index.js` and the `dhExchanges` collection (`dh.js` unchanged). Exchanges store participant ids, public keys, `status`, `createdAt` and `acceptedAt`. Validation uses `checkBase64Key()` and `checkDHPublicKey()` (256 bytes, value between 2 and prime - 2). The accept update is filtered by `status: "pending"` to block double acceptance. To verify a private key, the route loads it with `setPrivateKey()`, calls `generateKeys()` to derive its public key, and compares it with the registered key before calling `computeSharedSecret()`. Keys and secrets are never logged or saved.

**B08.2 test results:** 48 checks passed using three disposable accounts. Covered: key generation (201, no-store), matching secrets for both participants, pending/accepted flow, 401 without login, 403 for wrong origin/CSRF/outsider/wrong accepter, 400 for self-exchange, bad emails, invalid Base64, wrong-length, zero and oversized keys, wrong private key, 404 for unknown user/exchange, 400 for invalid ids, 409 for repeated acceptance and computing a pending exchange. Database check showed only the expected `dhExchanges` fields, no private keys or secrets, and test users, exchanges and sessions were removed.

**Blockers:** none.

**Next phase:** B08.3 - next DH phase (planned note-sharing/frontend integration), scope to be confirmed before coding. No note sharing or frontend changes yet.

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
