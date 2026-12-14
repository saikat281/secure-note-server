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
