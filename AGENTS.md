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
