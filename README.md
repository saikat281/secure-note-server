# Secure Note - Backend

A small educational full-stack security project. Users create an account, log
in, and manage private notes. The backend demonstrates bcrypt password hashing,
RSA-encrypted note sharing and classical Diffie-Hellman (Security Lab only).

This repository contains the **backend only**. All API routes live in `index.js`.

> This is a learning project, not a production-ready product. Read the
> "Security limitations" section before using it for anything real.

## Technologies

- Node.js with ES modules (`"type": "module"`)
- Express 5, `cors`, `dotenv`, `express.json()`
- MongoDB through the native `mongodb` driver (no Mongoose)
- `express-session` + `connect-mongo` for database-backed sessions
- `bcrypt` for password hashing (12 salt rounds)
- Node built-in `node:crypto` for RSA (`rsa.js`) and Diffie-Hellman (`dh.js`)

## Project structure

```
secure-note-server/
  index.js          # server setup, database connection and all API routes
  rsa.js            # RSA key generation, encrypt and decrypt helpers
  dh.js             # classical Diffie-Hellman helpers (Security Lab only)
  package.json
  .env              # real local secrets (created manually, gitignored)
  .gitignore
  AGENTS.md         # development notes and phase history
  README.md
```

## Setup

1. Install dependencies:

   ```bash
   npm install
   ```

2. Create a `.env` file in the project root with real values (see
   "Environment variables" below). `MONGODB_URI` and `SESSION_SECRET` are required.

3. Start the server:

   ```bash
   npm start
   ```

   Development mode with auto-restart:

   ```bash
   npm run dev
   ```

The server refuses to start without `MONGODB_URI` and `SESSION_SECRET`.
It connects to MongoDB first and retries every 5 seconds if the connection fails.

## Environment variables

| Variable | Required | Description |
| --- | --- | --- |
| `PORT` | no | Server port. Defaults to `5000`. |
| `MONGODB_URI` | yes | MongoDB connection string. |
| `DB_NAME` | no | Database name. Defaults to `secureNote`. |
| `CLIENT_URL` | no | Allowed frontend origin. Defaults to `http://localhost:3000`. |
| `SESSION_SECRET` | yes | Secret used to sign session cookies. Use a long random value. |
| `NODE_ENV` | no | Set to `production` to enable `secure` cookies (requires HTTPS). |

Never commit the real `.env` file. Keep all secrets in `.env` or real
environment variables.

## API endpoints

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| GET | `/` | no | API running check |
| GET | `/api/health` | no | Status plus database state |
| POST | `/api/auth/signup` | no | Create account |
| POST | `/api/auth/login` | origin | Log in and start a session |
| GET | `/api/auth/me` | session | Current user and CSRF token |
| POST | `/api/auth/logout` | origin + CSRF | Destroy session and clear cookie |
| POST | `/api/rsa/generate-keys` | session + origin + CSRF | Create account RSA pair (private key returned once) |
| GET | `/api/rsa/public-key` | session | Current user's public RSA key |
| GET | `/api/security/activities` | session | Current user's 100 newest security activities |
| DELETE | `/api/security/activities` | session + origin + CSRF | Clear current user's activity history |
| POST | `/api/lab/hashing/hash` | session + origin + CSRF | Hash a sample password |
| POST | `/api/lab/hashing/verify` | session + origin + CSRF | Verify a sample password against a hash |
| POST | `/api/lab/rsa/generate-keys` | session + origin + CSRF | Temporary RSA key pair |
| POST | `/api/lab/rsa/encrypt` | session + origin + CSRF | Encrypt a sample message (max 190 UTF-8 bytes) |
| POST | `/api/lab/rsa/decrypt` | session + origin + CSRF | Decrypt a sample ciphertext |
| POST | `/api/lab/dh/demonstrate` | session + origin + CSRF | Full modp14 DH demonstration for Alice and Bob |
| POST | `/api/notes` | session + origin + CSRF | Create note |
| GET | `/api/notes` | session | List own notes |
| GET | `/api/notes/:id` | session | Read one own note |
| PATCH | `/api/notes/:id` | session + origin + CSRF | Update own note |
| DELETE | `/api/notes/:id` | session + origin + CSRF | Delete own note |
| POST | `/api/notes/:id/share` | session + origin + CSRF | Share a note with another user (RSA) |
| GET | `/api/shared-notes/sent` | session | Notes the current user has sent |
| GET | `/api/shared-notes/received` | session | Notes the current user has received |
| POST | `/api/shared-notes/:id/decrypt` | session + origin + CSRF | Decrypt a received shared note |

State-changing browser routes return `403` for untrusted origins or a missing or
invalid `x-csrf-token` header. Requests without an `Origin` header (for example
`curl`) are allowed to pass the origin check but still need a valid session.

## Database collections

Database: `secureNote` by default (`DB_NAME` overrides it).

- `users` - `name`, `email` (lowercase, unique index), `passwordHash`,
  `createdAt`, optional `rsaPublicKey`, optional `rsaKeyCreatedAt`.
- `notes` - `ownerId`, `title`, `content`, `createdAt`, `updatedAt`;
  index on `ownerId, updatedAt`.
- `sharedNotes` - `noteId`, `senderId`, `recipientId`, `encryptedContent`,
  `algorithm` (`RSA-OAEP-SHA-256`), `createdAt`; indexes on sender and recipient.
- `securityActivities` - `userId`, `algorithm`, `operation`, `duration` (ms),
  `status` (`success` or `failed`), `createdAt`; index on `userId, createdAt`.
- `sessions` - managed by `connect-mongo` (24-hour session lifetime).

No other collections are required. Only public RSA keys are stored; private keys
and shared secrets are never persisted.

## Security limitations

- **Personal notes are stored as plaintext.** Only shared snapshots are encrypted.
- **Shared note snapshots use RSA encryption** (RSA-OAEP with SHA-256, 2048-bit keys).
- **RSA private keys are submitted to the backend** when decrypting a shared note.
  The backend uses the key only for that request and does not store or log it.
- **This is not end-to-end encryption.** The backend can see plaintext notes and,
  during decryption, receives the private key.
- **RSA shared payload limit is 190 UTF-8 bytes** for the full JSON snapshot
  (`{"title":"...","content":"..."}`). Larger notes cannot be shared this way.
- **Lost account RSA private keys cannot be recovered.** The server never stores
  the private key and cannot regenerate it for an existing account.
- **Diffie-Hellman is available only in the Security Lab.** It uses temporary
  demonstration values and is never used for notes or account keys.
- RSA private keys are only returned once, when the key pair is created.
- Sessions and rate limits are held in memory or a single server process; there is
  no horizontal scaling support.
- **This is an educational security project** and has not been independently
  security-audited.
