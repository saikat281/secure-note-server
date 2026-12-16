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
- Scripts: `npm start` (node), `npm run dev` (node --watch), `npm test` (syntax check of the three JavaScript files). `nodemon` was removed in B12.1 because it was unused.

## Folder Structure

```
secure-note-server/
  index.js          # server setup, database connection, all API routes
  rsa.js            # RSA key generation, encrypt and decrypt helpers
  dh.js             # classical Diffie-Hellman helpers (Security Lab only)
  package.json
  .env              # real local secrets (gitignored, never edit or expose)
  .gitignore        # ignores .env and node_modules
  AGENTS.md
  README.md         # project overview, setup, API and limitations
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
8. **B09.1 RSA note sharing** - encrypted note snapshots, sent/received lists and recipient-side decryption.
9. **B09.2 Send note integration** - completed by the frontend teammate; frontend code is not in this backend repo.
10. **B10.1 Security activity monitor** - `securityActivities` collection plus protected list/clear APIs.
11. **B11.1 Security Lab** - bcrypt, RSA and classical Diffie-Hellman demonstration APIs with measured timings and activity logging.
12. **B12.1 Final backend testing, security review and cleanup** - full regression run, removed the unused `nodemon` dependency, removed `.env.example` (which had contained real credentials), added logout origin checking, and added `README.md`.

## API Endpoints

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| GET | `/` | no | API running check |
| GET | `/api/health` | no | Status plus database state |
| POST | `/api/auth/signup` | no | Create account (201, 400, 409) |
| POST | `/api/auth/login` | origin | Log in, start session (200, 400, 401, 429) |
| GET | `/api/auth/me` | session | Current user and CSRF token |
| POST | `/api/auth/logout` | origin + CSRF | Destroy session and clear cookie |
| POST | `/api/rsa/generate-keys` | session + origin + CSRF | Create RSA pair, private key returned once (201, 409) |
| GET | `/api/rsa/public-key` | session | Current user's public key (404 with `hasKey: false` if none) |
| GET | `/api/security/activities` | session | Current user's 100 newest security activities |
| DELETE | `/api/security/activities` | session + origin + CSRF | Clear only the current user's activity history |
| POST | `/api/lab/hashing/hash` | session + origin + CSRF | Hash a sample password; returns `{ hash, duration }` |
| POST | `/api/lab/hashing/verify` | session + origin + CSRF | Compare a sample password; returns `{ matched, duration }` |
| POST | `/api/lab/rsa/generate-keys` | session + origin + CSRF | Temporary 2048-bit RSA pair; returns keys and duration |
| POST | `/api/lab/rsa/encrypt` | session + origin + CSRF | Encrypt a sample message (max 190 bytes) |
| POST | `/api/lab/rsa/decrypt` | session + origin + CSRF | Decrypt a sample ciphertext |
| POST | `/api/lab/dh/demonstrate` | session + origin + CSRF | Full modp14 DH demo for Alice and Bob |
| POST | `/api/notes` | session + origin + CSRF | Create note |
| GET | `/api/notes` | session | List own notes, newest update first |
| GET | `/api/notes/:id` | session | Read one own note |
| PATCH | `/api/notes/:id` | session + origin + CSRF | Update title/content of own note |
| DELETE | `/api/notes/:id` | session + origin + CSRF | Delete own note |
| POST | `/api/notes/:id/share` | session + origin + CSRF | Share own note with another user (RSA snapshot) |
| GET | `/api/shared-notes/sent` | session | Notes the current user has sent, newest first |
| GET | `/api/shared-notes/received` | session | Notes the current user has received, newest first |
| POST | `/api/shared-notes/:id/decrypt` | session + origin + CSRF | Decrypt a received shared note |

State-changing browser routes also use `checkTrustedOrigin` where noted. Invalid JSON returns a JSON 400 from the final error handler.

## Database Collections

Database: `secureNote` by default (`DB_NAME` overrides it).

- `users` - `name`, `email` (lowercase, unique index), `passwordHash`, `createdAt`, optional `rsaPublicKey`, optional `rsaKeyCreatedAt`.
- `notes` - `ownerId`, `title`, `content`, `createdAt`, `updatedAt`; index on `ownerId, updatedAt`.
- `sharedNotes` - `noteId`, `senderId`, `recipientId`, `encryptedContent`, `algorithm` (`RSA-OAEP-SHA-256`), `createdAt`; indexes on sender and recipient.
- `securityActivities` - `userId`, `algorithm`, `operation`, `duration` (milliseconds), `status` (`success` or `failed`), `createdAt`; index on `userId, createdAt`.
- `sessions` - managed by `connect-mongo`.

Only public RSA keys are stored. Private RSA/DH keys, shared secrets, note plaintext and decrypted text are never saved in activity records or logs. The old `dhExchanges` collection no longer exists in the database and is not referenced by the code.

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
- Never expose or overwrite environment secrets. `.env` is gitignored; never commit real credentials.
- The only allowed security algorithms are bcrypt hashing, RSA and classical Diffie-Hellman. No ECDH, no JWT, no Better Auth, no Firebase, no Mongoose.
- Diffie-Hellman always uses the standardized modp14 (2048-bit) group. It is exposed only through the Security Lab endpoints and is never used for note encryption or account keys. Keys and shared secrets are Base64 text and are never logged or stored.
- Security activities store only user id, algorithm, operation, measured duration, status and timestamp. The user id always comes from the session, and there is no public activity creation API.
- Lab endpoints use temporary demonstration values only. They never read account passwords or account private keys, never persist sample passwords, hashes, messages, private keys or shared secrets, and are limited to 30 requests per user per minute.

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

## B10.1: Security Activity Monitor Backend (completed)

### Changed files

- `index.js` - added `recordSecurityActivity()`, the `securityActivities` collection and index, activity recording in signup/login/RSA key generation/note encryption/note decryption, and two protected APIs.
- `AGENTS.md` - recorded B10.1.

`rsa.js`, `dh.js`, `package.json` and all existing API responses were left unchanged.

### Activity recording

Each record stores only `userId`, `algorithm`, `operation`, `duration`, `status` and `createdAt`. Durations are measured with `performance.now()` around the real crypto call only. Validation failures are not recorded as crypto operations.

| Operation | Algorithm | Recorded when |
| --- | --- | --- |
| `hash-password` | `bcrypt` | Signup hashing, after the user is created (`success`) |
| `verify-password` | `bcrypt` | Existing user's hash is compared (`success` or `failed`) |
| `generate-keypair` | `RSA` | Real key generation attempt (failed on exception, success after saving) |
| `encrypt-note` | `RSA` | Real `encryptMessage()` call (failed on exception, success after saving) |
| `decrypt-note` | `RSA` | Real `decryptMessage()` call (`success` or `failed`) |

`recordSecurityActivity()` catches its own errors, so an insert problem never breaks authentication or encryption.

### API contracts

- `GET /api/security/activities` (session): up to 100 newest activities for the session user, response `{ activities: [{ id, algorithm, operation, duration, status, createdAt }] }`.
- `DELETE /api/security/activities` (session + trusted origin + CSRF): deletes only the session user's records, response `{ message, deletedCount }`.

### B10.1 test results

44 checks passed with disposable accounts: signup hashing, failed and successful password verification, RSA key generation, note encryption and decryption activities appeared with real positive durations; a real failed decryption was stored as `failed`; newest-first order worked; users could not read or clear each other's history; 401/403/CSRF/origin checks passed; signup and login still worked while activity inserts were forced to fail; stored records had only the allowed fields and no password, private key, note text or ciphertext. Existing auth, notes, RSA and shared-note APIs passed smoke checks. Test users, activities, notes, shared notes and sessions were removed.

## B11.1: Security Lab Backend (completed)

### Changed files

- `index.js` - added the six `/api/lab/...` endpoints, lab input validation helpers, an in-memory per-user lab rate limit, DH imports and lab activity recording.
- `AGENTS.md` - recorded B11.1.

`rsa.js`, `dh.js` and `package.json` were not modified. No new collection was created.

### Lab APIs

All lab routes use `requireAuth`, `checkTrustedOrigin`, `checkCsrfToken` and the per-user limit (30 requests per minute), and every response sets `Cache-Control: no-store`.

- `POST /api/lab/hashing/hash` - `{ password }`; sample must be non-empty and at most 72 UTF-8 bytes. Uses `bcrypt.hash()` with the existing 12 salt rounds. Response `{ hash, duration }`.
- `POST /api/lab/hashing/verify` - `{ password, hash }`; hash must be bcrypt with cost 12. Uses `bcrypt.compare()`. Response `{ matched, duration }` (mismatch is a `failed` activity).
- `POST /api/lab/rsa/generate-keys` - uses `generateRSAKeys()`. Response `{ publicKey, privateKey, duration }`.
- `POST /api/lab/rsa/encrypt` - `{ message, publicKey }`; message max 190 UTF-8 bytes, key must be a 2048-bit RSA PEM public key. Uses `encryptMessage()`. Response `{ ciphertext, duration }`.
- `POST /api/lab/rsa/decrypt` - `{ ciphertext, privateKey }`; ciphertext must be a 256-byte Base64 RSA value, key must be a 2048-bit RSA PEM private key. Uses `decryptMessage()`. Response `{ decryptedMessage, duration }`; wrong keys or ciphertext return a safe 400.
- `POST /api/lab/dh/demonstrate` - temporary Alice and Bob keys from `generateDHKeys()`, secrets from `computeSharedSecret()`. Response:

```
{
  algorithm: "Diffie-Hellman",
  group: "modp14",
  keySizeBits: 2048,
  encoding: "base64",
  prime: "<base64>",
  generator: "<base64>",
  alice: { publicKey: "<base64>", privateKey: "<base64>", sharedSecret: "<base64>" },
  bob:   { publicKey: "<base64>", privateKey: "<base64>", sharedSecret: "<base64>" },
  secretsMatch: true,
  durations: {
    aliceKeyGenerationMs: <number>,
    bobKeyGenerationMs: <number>,
    aliceSecretComputationMs: <number>,
    bobSecretComputationMs: <number>
  }
}
```

All DH values above are temporary teaching values; no exchange request or account DH key is created and no DH data is saved.

### Lab activity operations

Recorded through the existing `recordSecurityActivity()` with real `performance.now()` timings: `bcrypt / lab-hash-password`, `bcrypt / lab-verify-password`, `RSA / lab-generate-keypair`, `RSA / lab-encrypt`, `RSA / lab-decrypt`, `DH / lab-generate-keypair`, `DH / lab-compute-shared-secret`. Validation failures are not recorded, and recording errors never break a lab response.

### B11.1 test results

55 checks passed with disposable accounts: hashing/verification with correct and wrong samples; 72-byte limit; cost-12 hash restriction; 2048-bit RSA keys; 190-byte message limit; successful and failed decrypts; invalid key/ciphertext rejection; DH demo with modp14, 256-byte prime, matching secrets and real durations; all seven lab activity types logged with correct `success`/`failed` status; 401/403/origin/CSRF checks; 429 rate limit; lab APIs still worked while activity inserts were forced to fail; stored activity records contained only allowed metadata and no lab secrets; account RSA and notes APIs still worked. Test users, activities, notes and sessions were removed.

## B12.1: Final Backend Testing, Security Review and Project Cleanup (completed)

### Changed files

- `index.js` - added `checkTrustedOrigin` to `POST /api/auth/logout` so every state-changing auth route checks the origin and CSRF token. No other route logic was rewritten.
- `.env.example` - contained a real MongoDB connection string; placeholders were written first, then the file was removed on user request.
- `package.json` - added a description, replaced the placeholder `test` script with a syntax check, and removed the unused `nodemon` devDependency.
- `package-lock.json` - synchronized with the removed `nodemon` dependency.
- `README.md` - created with overview, technologies, setup, environment variables, API endpoints, collections and security limitations.
- `AGENTS.md` - recorded B12.1.

`rsa.js`, `dh.js` and all working API contracts were left unchanged.

### Confirmed bugs and fixes

1. **Real credentials in `.env.example`** - the file contained an actual `mongodb+srv://` username, password and cluster host. Replaced with placeholders. Because the value was already committed, the MongoDB password must be rotated manually. History was not rewritten.
2. **Logout skipped the origin check** - logout had CSRF protection but no trusted-origin check, unlike the other state-changing routes. Added `checkTrustedOrigin`; the response contract is unchanged (200/403/500).

No other confirmed functional bugs were found. The three initial regression failures were caused by a stale dev server on port 5000 that was still running old code; a fresh instance on a separate port passed every check.

### Security review results

All items below were verified by code review and the regression run:

- Passwords are hashed with bcrypt (12 salt rounds); plaintext passwords are never stored, logged or returned.
- Sessions are stored in MongoDB, regenerated after login, use a 24-hour lifetime, and the cookie is `httpOnly` and `sameSite: "lax"` (`secure` only in production).
- Protected APIs call `requireAuth`; missing or stale sessions return 401.
- Every state-changing route (signup aside, which is public) checks trusted origin and the CSRF token, including logout as of B12.1.
- Notes are always filtered by the session `ownerId`; shared notes are only readable/decryptable by the intended recipient.
- RSA private keys are returned once and never persisted or logged. Account public keys cannot be overwritten (409 plus a conditional update filter).
- Shared notes store only RSA-OAEP/SHA-256 ciphertext snapshots and metadata.
- The 190-byte shared payload limit is enforced and tested at exactly 190 bytes (accepted) and 191 bytes (rejected).
- Security Lab uses temporary demonstration values only, with `Cache-Control: no-store`; lab rate limiting returned 429 on request 31.
- Security activities store only `userId`, `algorithm`, `operation`, `duration`, `status` and `createdAt`.
- Input validation and error responses return safe JSON; invalid JSON returns a JSON 400; error logs contain reasons only.
- `.env` is gitignored and `.env.example` has been removed; no real secrets are tracked in the current tree.

### Regression test results

119 checks passed and 0 failed using disposable accounts on a fresh server instance (temporary test script, removed afterward). Covered: signup, duplicate registration, invalid signup, wrong password, login rate limit, logout protections, session persistence, origin/CSRF/auth enforcement, notes CRUD and isolation, account RSA generation, duplicate-key rejection, public-key retrieval, share validation, exact/oversized payloads, sent/received lists, correct and incorrect private-key decryption, unauthorized access, snapshot persistence after note edit/delete, activity retrieval/clearing, hashing lab, RSA lab, DH lab, lab rate limiting, and database-level field/index/session checks. `npm test` (syntax check) passed. All disposable test users, notes, shared notes, activities and sessions were removed; a final check found 0 leftover test users.

### Known limitations

- Personal notes are stored as plaintext; only shared snapshots are encrypted.
- RSA private keys are submitted to the backend during shared-note decryption; this is not end-to-end encryption.
- The RSA shared payload limit is 190 UTF-8 bytes.
- Lost account RSA private keys cannot be recovered.
- Diffie-Hellman is available only in the Security Lab.
- Login and lab rate limits are in memory, so they reset on restart and do not work across multiple processes.
- There is no automated test suite in the repository; B12.1 regression testing used a temporary script.
- The leaked `.env.example` MongoDB credential must be rotated.
- This remains an educational project and has not been independently audited.

### Blockers and deployment

- **Blockers:** none for the backend code.
- **Action required:** rotate the MongoDB credential that was previously committed in `.env.example`.
- **Deployment:** pending and handled manually. B12.1 did not deploy or configure any hosting service, and nothing was committed or pushed.

## Current Status and Next Phase

All backend phases above are implemented and manually tested. No automated tests.

**B08.1 (completed and preserved):** `dh.js` is unchanged and still exports `generateDHKeys()` and `computeSharedSecret()` using the standard modp14 (2048-bit) group with Base64 keys and secrets. It is kept for the Security Lab only.

**B08.2 (removed):** the five `/api/dh/...` endpoints, `getExchangeResponse()`, `checkBase64Key()`, `checkDHPublicKey()`, the DH import, the `dhExchangesCollection` reference and its index creation code were removed from `index.js`. `dh.js` and `rsa.js` were not modified. `dhExchanges` was later dropped by the cleanup commit and is no longer referenced.

**B08.3:** skipped. DH is no longer part of the production roadmap.

**B09.1 (completed):** RSA encrypted note sharing backend implemented with the 4 endpoints above. Manual API tests passed (disposable accounts): successful share + decrypt; sent/received isolation; wrong private key rejected; unauthorized decrypt rejected; unknown recipient/recipient without RSA key rejected; self-share and non-owner share rejected; invalid ObjectIds/missing fields rejected; exact 190-byte payload accepted and decrypted; 191-byte and oversized Unicode payloads rejected; auth/origin/CSRF protection enforced; editing/deleting original note did not affect shared snapshot; MongoDB shared-note docs contained only encrypted snapshot/metadata (no plaintext title/content, no private key). Existing auth, notes, and RSA APIs still passed smoke checks. Disposable test users/notes/shared records/sessions were cleaned up.

**B09.2 (completed):** send-note frontend integration was completed separately by the frontend teammate. No frontend code lives in this backend repository.

**B09.3 (pending):** remaining frontend integration, handled separately by the frontend teammate. It does not block B11.1.

**B10.1 (completed):** security activity monitor backend implemented with the `securityActivities` collection, `recordSecurityActivity()`, recording for bcrypt hashing/verification and RSA key generation/note encryption/note decryption, and the two protected activity APIs described above.

**B10.2 (completed):** finished according to the project plan; it added no backend code to this repository.

**B11.1 (completed):** Security Lab backend implemented with the six lab endpoints, temporary bcrypt/RSA/DH demonstrations, real timings, lab activity logging and a 30-requests-per-minute per-user limit. DH remains Security-Lab-only and is not used for notes or account keys.

**B12.1 (completed):** Final backend testing, security review and project cleanup. 119/119 regression checks passed with disposable accounts, `.env.example` was removed, logout now checks the trusted origin, unused `nodemon` was removed, and `README.md` was added. `rsa.js` and `dh.js` were unchanged. No deployment, commit or push was performed.

**Blockers:** none for the backend code. The MongoDB credential previously present in `.env.example` must be rotated manually.

**Next phase:** none planned for the backend. Deployment is pending and handled manually. B09.3 frontend integration remains with the frontend teammate.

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
