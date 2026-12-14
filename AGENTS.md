# AGENTS.md

## Project Purpose

Secure Note is a small full-stack learning project. Users create an account, log in, and manage private notes. Security is the main topic: passwords are hashed with bcrypt, RSA is used for note security, and classical Diffie-Hellman is kept for the Security Lab only.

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
  dh.js             # classical Diffie-Hellman helpers (Security Lab only)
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
7. **B08.1 Core classical DH** - `dh.js` with `generateDHKeys()` and `computeSharedSecret()` using the standard modp14 (2048-bit) group; preserved for the Security Lab.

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

Only public RSA keys are stored. Private RSA and DH keys are never saved or logged. A leftover `dhExchanges` collection exists in the current database with 0 documents; the code no longer references it, and it must not be dropped automatically.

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
- Diffie-Hellman always uses the standardized modp14 (2048-bit) group and is used only in Security Lab work, not by production APIs. Keys and shared secrets are Base64 text and are never logged or stored.

## B09.1: RSA Note Sharing Backend (completed)

### Changed files

- `index.js` - added 4 shared-note APIs, shared-note response formatting, and `sharedNotes` indexes.
- `AGENTS.md` - recorded B09.1 details and status.

`rsa.js`, `dh.js`, `package.json`, and existing auth/notes/RSA behavior were not rewritten.

### Features / APIs

- `POST /api/notes/:id/share` (auth + trusted origin + CSRF)
  - Request: `{ "recipientEmail": "user@example.com" }` (normalized with trim + lowercase)
  - Checks: valid note ObjectId, valid email, owner owns note, recipient exists, not self-sharing, recipient has `rsaPublicKey`.
  - Builds JSON snapshot `{"title":"...","content":"..."}` and validates full payload size with `Buffer.byteLength(payload, "utf8")` (max 190 bytes).
  - Encrypts snapshot with recipient public key via `encryptMessage()`.
  - Stores only encrypted snapshot metadata in `sharedNotes`.
  - Response `201`: `{ message, sharedNote: { id, noteId, senderId, senderEmail, recipientId, recipientName, recipientEmail, algorithm, createdAt } }` (no ciphertext/private key/plaintext).
- `GET /api/shared-notes/sent` (auth)
  - Returns only current user's sent shares, newest first.
  - Response `200`: `{ sharedNotes: [ { id, noteId, senderId, senderName, senderEmail, recipientId, recipientName, recipientEmail, encryptedContent, algorithm, createdAt } ] }`
- `GET /api/shared-notes/received` (auth)
  - Returns only current user's received shares, newest first.
  - Same safe shape as sent list.
- `POST /api/shared-notes/:id/decrypt` (auth + trusted origin + CSRF)
  - Request: `{ "privateKey": "-----BEGIN PRIVATE KEY-----..." }`
  - Sets `Cache-Control: no-store`.
  - Checks: valid shared-note ObjectId, private key present, shared note belongs to current recipient, recipient has saved public key.
  - Verifies supplied private key matches recipient's stored public key (derives public key and compares PEM).
  - Decrypts with `decryptMessage()`, parses JSON, validates `title`/`content` strings.
  - Response `200`: `{ message, sharedNoteId, note: { title, content } }`
  - Private key and decrypted content are never stored or logged.

### Database (`sharedNotes`)

Stored fields:
- `noteId` (ObjectId)
- `senderId` (ObjectId)
- `recipientId` (ObjectId)
- `encryptedContent` (Base64 ciphertext string)
- `algorithm` (`RSA-OAEP-SHA-256`)
- `createdAt` (Date)

Indexes: `{ senderId: 1, createdAt: -1 }`, `{ recipientId: 1, createdAt: -1 }`.

No plaintext title/content and no private keys are stored in `sharedNotes`. Shared records are independent snapshots (editing/deleting original note does not change them).

## Current Status and Next Phase

All backend phases above are implemented and manually tested. No automated tests.

**B08.1 (completed and preserved):** `dh.js` is unchanged and still exports `generateDHKeys()` and `computeSharedSecret()` using the standard modp14 (2048-bit) group with Base64 keys and secrets. It is kept for the Security Lab only.

**B08.2 (removed):** the five `/api/dh/...` endpoints, `getExchangeResponse()`, `checkBase64Key()`, `checkDHPublicKey()`, the DH import, the `dhExchangesCollection` reference and its index creation code were removed from `index.js`. `dh.js` and `rsa.js` were not modified, and no database records or collections were dropped.

**B08.3:** skipped. DH is no longer part of the production roadmap.

**B09.1 (completed):** RSA encrypted note sharing backend implemented with the 4 endpoints above. Manual API tests passed (disposable accounts): successful share + decrypt; sent/received isolation; wrong private key rejected; unauthorized decrypt rejected; unknown recipient/recipient without RSA key rejected; self-share and non-owner share rejected; invalid ObjectIds/missing fields rejected; exact 190-byte payload accepted and decrypted; 191-byte and oversized Unicode payloads rejected; auth/origin/CSRF protection enforced; editing/deleting original note did not affect shared snapshot; MongoDB shared-note docs contained only encrypted snapshot/metadata (no plaintext title/content, no private key). Existing auth, notes, and RSA APIs still passed smoke checks. Disposable test users/notes/shared records/sessions were cleaned up.

**Blockers:** none.

**Next phase:** B09.2 Send Note Frontend Integration.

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
