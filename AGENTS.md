# AGENTS.md

## Project Rules

- Write simple, beginner-friendly JavaScript.
- Use descriptive variable names and short comments.
- Keep all backend APIs in `index.js`.
- Avoid unnecessary files, folders and abstractions.
- Reuse installed packages; install only what is necessary.
- Never expose or overwrite existing environment secrets.
- Do not use Better Auth, Firebase, JWT or Mongoose.
- The only core security algorithms are bcrypt hashing, RSA and classical Diffie-Hellman.
- Write code for a beginner-level JavaScript student.
- Use simple async/await, if/else and try/catch.
- Avoid advanced JavaScript patterns and overengineering.
- Avoid unnecessary helper functions and abstractions.
- Add short comments explaining important logic.

## Backend Phase 1: Server Foundation

- Preserve the existing server setup.
- Express, cors, dotenv and `express.json()` are configured.
- MongoDB is connected with the native `mongodb` driver using `MONGODB_URI` from `.env`.
- The database name is `secureNoteDB` unless `DB_NAME` is set.
- Collection references: `users`, `notes` and `sharedNotes`.
- Endpoints: `GET /` and `GET /api/health`.
- The server starts only after a successful database connection.
- Connection errors are logged and retried every 5 seconds without crashing the process.
- Scripts: `npm start` runs with node; `npm run dev` runs with nodemon.
- `.env` and `node_modules` are gitignored.
- `.env.example` contains placeholder values only.

Follow AGENTS.md. Review existing index.js and package.json.

## Implement B02: Manual Signup API.

- Create POST /api/auth/signup in index.js.
- Accept name, email and password.
- Validate required fields, email format and password length.
- Normalize email and create a unique email index.
- Reject duplicate email registrations with status 409.
- Hash passwords using bcrypt with salt rounds 12.
- Enforce minimum 8 characters and maximum 72 UTF-8 bytes.
- Store name, email, hashed password and createdAt in users.
- Return status 201 with safe user information only.
- Handle validation, duplicate-key and server errors properly.
- Never return or log passwords or password hashes.

Reuse existing MongoDB connection and installed packages.
Always write beginner-friendly code with short comments.
Keep all APIs in index.js.

No login, sessions, JWT, RSA, DH or frontend changes.
No unnecessary files or dependencies.

Test valid signup, duplicate email and invalid inputs.
Verify password hashing using a disposable test account.
Report results and blockers briefly.

## B07.2: RSA Key Management Backend

- Added `POST /api/rsa/generate-keys` and `GET /api/rsa/public-key` in `index.js`.
- Reused `generateRSAKeys()` from `rsa.js` (Node built-in `crypto`, 2048-bit RSA, PEM keys).
- `POST /api/rsa/generate-keys` is protected by `requireAuth`, `checkTrustedOrigin`, and `checkCsrfToken`.
- It generates a key pair for the current user and saves only `rsaPublicKey` and `rsaKeyCreatedAt` in the `users` document.
- It prevents overwriting existing keys, including concurrent requests, with a conditional MongoDB update (`rsaPublicKey` must not exist). If a key already exists, it returns `409`.
- On success it returns `201`, `Cache-Control: no-store`, the public key, the private key, and `keyCreatedAt`. The private key is returned only this one time and is never saved or logged.
- `GET /api/rsa/public-key` is protected by `requireAuth`. It returns the user's public key and creation date, or a clear `404` response (`hasKey: false`) when no key exists.
- No private key is returned by any other API.

### Test results

- Disposable test account: signup/login worked.
- `POST /api/rsa/generate-keys` without auth returned `401`; missing CSRF returned `403`; wrong origin returned `403`.
- `GET /api/rsa/public-key` before generation returned `404` with `hasKey: false`.
- Successful generation returned `201`, `Cache-Control: no-store`, PEM public/private keys, and `keyCreatedAt`.
- Duplicate generation returned `409` and did not return a private key.
- `GET /api/rsa/public-key` after generation returned `200` with the same public key and created date, and no private key.
- Concurrent generation requests (4 at once) produced one `201` and three `409` responses; only one response contained a private key.
- MongoDB check confirmed test user documents contained `rsaPublicKey` and `rsaKeyCreatedAt` only, with no private key field/value stored. Test users/sessions were cleaned up.

### Blockers

- None blocking. Local `node_modules` were present from earlier work; no new packages were needed.

### Next phase

- Add frontend flow for generating/saving the private key safely (user-controlled storage), then use RSA public keys for note sharing/encryption workflows. No Diffie-Hellman yet.
