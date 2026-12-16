// ✅ FIXED VERSION.
//
// Same app as ../../vulnerable/src/app.js with the fixes applied. Every fix is
// marked with a "FIX #n" comment. Compare the two files with:
//   diff vulnerable/src/app.js fixed/src/app.js

const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { rateLimit } = require('express-rate-limit');
const config = require('./config');
const { createDb } = require('./db');

function createApp() {
  const db = createDb();
  const app = express();
  app.use(express.json());

  // A hash of a random throwaway password. Used so that login takes about the same
  // time whether or not the username exists (avoids leaking which usernames exist).
  const DUMMY_HASH = bcrypt.hashSync('not-a-real-password', config.BCRYPT_ROUNDS);

  // ---------------------------------------------------------------------------
  // Authentication middleware: checks the JWT and loads the user from the DB.
  // ---------------------------------------------------------------------------
  function authenticate(req, res, next) {
    const [scheme, token] = (req.headers.authorization || '').split(' ');
    if (scheme !== 'Bearer' || !token) {
      return res.status(401).json({ error: 'Missing or malformed Authorization header' });
    }
    try {
      // Pin the algorithm so a token cannot choose a weaker one.
      const payload = jwt.verify(token, config.JWT_SECRET, { algorithms: ['HS256'] });
      const user = db.prepare('SELECT * FROM users WHERE id = ?').get(payload.sub);
      if (!user) return res.status(401).json({ error: 'Unknown user' });
      req.user = user;
      next();
    } catch {
      res.status(401).json({ error: 'Invalid or expired token' });
    }
  }

  // ✅ FIX #2: function-level authorization. Authentication answers "who are you?";
  //    this answers "are you allowed to do THIS?". The role is read from the database,
  //    not from anything the client sends.
  function requireAdmin(req, res, next) {
    if (req.user.role !== 'admin') {
      return res.status(403).json({ error: 'Admin role required' });
    }
    next();
  }

  // ✅ FIX #3b: at most 5 login attempts per minute per IP address.
  //    Limitation: the counter lives in this process's memory (see README).
  const loginLimiter = rateLimit({
    windowMs: 60 * 1000,
    limit: 5,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    message: { error: 'Too many login attempts. Try again in a minute.' },
  });

  // ---------------------------------------------------------------------------
  // Auth routes
  // ---------------------------------------------------------------------------
  app.post('/auth/register', async (req, res) => {
    const { username, password } = req.body || {};
    if (typeof username !== 'string' || typeof password !== 'string' || !username || !password) {
      return res.status(400).json({ error: 'username and password (strings) are required' });
    }
    try {
      // ✅ FIX #3a: only the bcrypt hash is stored.
      const passwordHash = await bcrypt.hash(password, config.BCRYPT_ROUNDS);
      const info = db
        .prepare("INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'user')")
        .run(username, passwordHash);
      res.status(201).json({ id: Number(info.lastInsertRowid), username });
    } catch (err) {
      if (err.code === 'SQLITE_CONSTRAINT_UNIQUE') {
        return res.status(409).json({ error: 'Username already taken' });
      }
      throw err;
    }
  });

  app.post('/auth/login', loginLimiter, async (req, res) => {
    const { username, password } = req.body || {};
    if (typeof username !== 'string' || typeof password !== 'string') {
      return res.status(400).json({ error: 'username and password (strings) are required' });
    }

    // ✅ FIX #4: parameterized query. The input is passed as DATA, never as SQL,
    //    so quotes and keywords in it have no special meaning.
    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);

    // ✅ FIX #3a: compare against the bcrypt hash (always run one comparison).
    const passwordOk = await bcrypt.compare(password, user ? user.password_hash : DUMMY_HASH);

    if (!user || !passwordOk) {
      // Same message for "no such user" and "wrong password".
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const token = jwt.sign({ sub: String(user.id) }, config.JWT_SECRET, {
      algorithm: 'HS256',
      expiresIn: config.JWT_EXPIRES_IN,
    });
    res.json({ token });
  });

  // ---------------------------------------------------------------------------
  // Users
  // ---------------------------------------------------------------------------
  // ✅ FIX #5: build the response from an explicit allow-list of fields. New columns
  //    added to the table later are NOT exposed by accident.
  app.get('/users/me', authenticate, (req, res) => {
    const { id, username } = req.user;
    res.json({ id, username });
  });

  // ---------------------------------------------------------------------------
  // Bookings
  // ---------------------------------------------------------------------------
  app.get('/bookings', authenticate, (req, res) => {
    const rows = db.prepare('SELECT * FROM bookings WHERE user_id = ?').all(req.user.id);
    res.json(rows);
  });

  app.post('/bookings', authenticate, (req, res) => {
    const { title, date, notes } = req.body || {};
    if (typeof title !== 'string' || typeof date !== 'string' || !title || !date) {
      return res.status(400).json({ error: 'title and date (strings) are required' });
    }
    const info = db
      .prepare('INSERT INTO bookings (user_id, title, date, notes) VALUES (?, ?, ?, ?)')
      .run(req.user.id, title, date, typeof notes === 'string' ? notes : null);
    const created = db.prepare('SELECT * FROM bookings WHERE id = ?').get(info.lastInsertRowid);
    res.status(201).json(created);
  });

  // ✅ FIX #1: object-level authorization. The query only matches a booking that
  //    belongs to the caller. For someone else's booking we answer 404, exactly like
  //    a booking that does not exist, so ids cannot be probed to see what exists.
  app.get('/bookings/:id', authenticate, (req, res) => {
    const booking = db
      .prepare('SELECT * FROM bookings WHERE id = ? AND user_id = ?')
      .get(req.params.id, req.user.id);
    if (!booking) return res.status(404).json({ error: 'Booking not found' });
    res.json(booking);
  });

  // ---------------------------------------------------------------------------
  // Admin
  // ---------------------------------------------------------------------------
  // ✅ FIX #2: requireAdmin runs after authenticate.
  app.delete('/admin/users/:id', authenticate, requireAdmin, (req, res) => {
    const info = db.prepare('DELETE FROM users WHERE id = ?').run(req.params.id);
    if (info.changes === 0) return res.status(404).json({ error: 'User not found' });
    res.status(204).end();
  });

  // Return JSON (not HTML) for malformed request bodies etc.
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    const status = err.status && err.status < 500 ? err.status : 500;
    res.status(status).json({ error: status === 500 ? 'Internal server error' : err.message });
  });

  return { app, db };
}

module.exports = { createApp };
