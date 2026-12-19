const express = require('express');
const argon2 = require('argon2');
const db = require('../db');

const router = express.Router();

// Input rules
const USERNAME_RULE = /^[a-zA-Z0-9_]{3,30}$/;
const MIN_PASSWORD = 12;
const MAX_PASSWORD = 128;
const GENERIC_LOGIN_ERROR = { error: 'Invalid username or password.' };

// Used when the username doesn't exist, so every failed login takes the same time
let dummyHash;

// ---------- POST /auth/register ----------
router.post('/register', async (req, res) => {
  const { username, password } = req.body ?? {};

  if (typeof username !== 'string' || !USERNAME_RULE.test(username)) {
    return res.status(400).json({ error: 'Username must be 3-30 letters, numbers or underscores.' });
  }
  if (typeof password !== 'string' || password.length < MIN_PASSWORD || password.length > MAX_PASSWORD) {
    return res.status(400).json({ error: `Password must be ${MIN_PASSWORD}-${MAX_PASSWORD} characters.` });
  }

  try {
    const hash = await argon2.hash(password, { type: argon2.argon2id });
    // Only username + hash are saved. Role is NOT taken from the request.
    db.prepare('INSERT INTO users (username, password_hash) VALUES (?, ?)').run(username, hash);
    return res.status(201).json({ message: 'Account created.' });
  } catch (err) {
    if (err.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return res.status(409).json({ error: 'Username already taken.' });
    }
    console.error(err);
    return res.status(500).json({ error: 'Something went wrong.' });
  }
});

// ---------- POST /auth/login ----------
router.post('/login', async (req, res) => {
  const { username, password } = req.body ?? {};

  if (typeof username !== 'string' || typeof password !== 'string' || password.length > MAX_PASSWORD) {
    return res.status(401).json(GENERIC_LOGIN_ERROR);
  }

  // The ? placeholder blocks SQL injection
  const user = db
    .prepare('SELECT id, username, password_hash, role FROM users WHERE username = ?')
    .get(username);

  // Always check a hash, even if the user doesn't exist
  dummyHash ??= await argon2.hash('timing-equaliser-not-a-real-password', { type: argon2.argon2id });
  const passwordOk = await argon2.verify(user ? user.password_hash : dummyHash, password);

  // Same message whether the username or the password was wrong
  if (!user || !passwordOk) {
    return res.status(401).json(GENERIC_LOGIN_ERROR);
  }

  return res.json({ message: `Welcome, ${user.username}.`, role: user.role });
});

module.exports = router;