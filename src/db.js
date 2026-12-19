const Database = require('better-sqlite3');

// Open (or create) the database file named in .env
const db = new Database(process.env.DB_FILE || 'data.sqlite');

// Create the users table the first time the app runs
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    UNIQUE NOT NULL,
    password_hash TEXT    NOT NULL,
    role          TEXT    NOT NULL DEFAULT 'user',
    created_at    TEXT    NOT NULL DEFAULT (datetime('now'))
  )
`);

module.exports = db;