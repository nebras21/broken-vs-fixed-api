// ⚠️  VULNERABLE VERSION - FOR LOCAL LEARNING ONLY. NEVER DEPLOY THIS.
//
// A tiny booking API with deliberate security flaws. Every flaw is marked with a
// "FLAW #n" comment. The ../../fixed/src/app.js file is the same app with the
// fixes applied, so `diff` between the two files shows exactly what changed.

const express = require('express');
const jwt = require('jsonwebtoken');
const config = require('./config');
const { createDb } = require('./db');

function createApp() {
  const db = createDb();
  const app = express();
  app.use(express.json());

  // ---------------------------------------------------------------------------
  // Authentication middleware: checks the JWT and loads the user from the DB.
  // ---------------------------------------------------------------------------
  function authenticate(req, res, next) {
    const [scheme, token] = (req.headers.authorization || '').split(' ');
    if (scheme !== 'Bearer' || !token) {
      return res.status(401).json({ error: 'Missing or malformed Authorization header' });
    }
    try {
      const payload = jwt.verify(token, config.JWT_SECRET);
      const user = db.prepare('SELECT * FROM users WHERE id = ?').get(payload.sub);
      if (!user) return res.status(401).json({ error: 'Unknown user' });
      req.user = user;
      next();
    } catch {
      res.status(401).json({ error: 'Invalid or expired token' });
    }
  }

  // ---------------------------------------------------------------------------
  // Auth routes
  // ---------------------------------------------------------------------------
  app.post('/auth/register', (req, res) => {
    const { username, password } = req.body || {};
    if (typeof username !== 'string' || typeof password !== 'string' || !username || !password) {
      return res.status(400).json({ error: 'username and password (strings) are required' });
    }
    try {
      // Parameterized here on purpose: the SQL injection flaw is limited to /auth/login.
      // FLAW #3: the password is stored exactly as typed (plain text).
      const info = db
        .prepare("INSERT INTO users (username, password, role) VALUES (?, ?, 'user')")
        .run(username, password);
      res.status(201).json({ id: Number(info.lastInsertRowid), username });
    } catch (err) {
      if (err.code === 'SQLITE_CONSTRAINT_UNIQUE') {
        return res.status(409).json({ error: 'Username already taken' });
      }
      throw err;
    }
  });

  // FLAW #3 (API2 Broken Authentication): no limit on login attempts, so an
  //   attacker can try thousands of passwords per minute.
  // FLAW #4 (SQL injection): the query is built by concatenating user input.
  app.post('/auth/login', (req, res) => {
    const { username, password } = req.body || {};
    if (typeof username !== 'string' || typeof password !== 'string') {
      return res.status(400).json({ error: 'username and password (strings) are required' });
    }

    // ❌ FLAW #4: string concatenation. Input like  ' OR '1'='1  changes the query.
    // ❌ FLAW #3: comparing plain-text passwords inside SQL.
    const sql =
      "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'";

    let user;
    try {
      user = db.prepare(sql).get();
    } catch (err) {
      // Leaking the raw database error also helps an attacker (error-based injection).
      return res.status(500).json({ error: err.message });
    }

    if (!user) return res.status(401).json({ error: 'Invalid credentials' });

    const token = jwt.sign({ sub: String(user.id) }, config.JWT_SECRET, {
      expiresIn: config.JWT_EXPIRES_IN,
    });
    res.json({ token });
  });

  // ---------------------------------------------------------------------------
  // Users
  // ---------------------------------------------------------------------------
  // ❌ FLAW #5 (API3 Excessive Data Exposure): returns the WHOLE database row,
  //    including the password and internal fields.
  app.get('/users/me', authenticate, (req, res) => {
    res.json(req.user);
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

  // ❌ FLAW #1 (API1 BOLA / IDOR): any logged-in user can read ANY booking just by
  //    changing the id in the URL. The code never checks who owns the booking.
  app.get('/bookings/:id', authenticate, (req, res) => {
    const booking = db.prepare('SELECT * FROM bookings WHERE id = ?').get(req.params.id);
    if (!booking) return res.status(404).json({ error: 'Booking not found' });
    res.json(booking);
  });

  // ---------------------------------------------------------------------------
  // Admin
  // ---------------------------------------------------------------------------
  // ❌ FLAW #2 (API5 Broken Function Level Authorization): the route is meant for
  //    admins only, but it only checks that the caller is logged in, not their role.
  app.delete('/admin/users/:id', authenticate, (req, res) => {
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
