// ✅ FIXED VERSION.
//
// In-memory SQLite database, re-created and re-seeded on every start.
// Same schema and same demo data as the vulnerable app, except that passwords
// are stored as bcrypt hashes (column renamed to password_hash).

const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const config = require('./config');

function createDb() {
  const db = new Database(':memory:');

  db.exec(`
    CREATE TABLE users (
      id            INTEGER PRIMARY KEY AUTOINCREMENT,
      username      TEXT    NOT NULL UNIQUE,
      password_hash TEXT    NOT NULL,            -- FIX #3: bcrypt hash, never plain text
      role          TEXT    NOT NULL DEFAULT 'user',
      internal_note TEXT,                        -- internal field, not meant for clients
      created_at    TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE bookings (
      id      INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title   TEXT    NOT NULL,
      date    TEXT    NOT NULL,
      notes   TEXT
    );
  `);

  // Demo data. Seed order matters: admin = id 1, alice = id 2, bob = id 3.
  const hash = (pw) => bcrypt.hashSync(pw, config.BCRYPT_ROUNDS);
  const addUser = db.prepare(
    'INSERT INTO users (username, password_hash, role, internal_note) VALUES (?, ?, ?, ?)'
  );
  addUser.run('admin', hash('admin-pass-123'), 'admin', 'Super admin - do not share');
  addUser.run('alice', hash('alice-pass-123'), 'user', 'VIP customer, 20% discount');
  addUser.run('bob', hash('bob-pass-123'), 'user', 'Chargeback history - watch closely');

  const addBooking = db.prepare(
    'INSERT INTO bookings (user_id, title, date, notes) VALUES (?, ?, ?, ?)'
  );
  // alice (user 2): bookings 1-2
  addBooking.run(2, 'Dentist appointment', '2027-01-10', 'Private: root canal treatment');
  addBooking.run(2, 'Flight to Oslo', '2027-02-03', 'Passport no. on file');
  // bob (user 3): bookings 3-4
  addBooking.run(3, 'Gym session', '2027-01-12', 'Bring towel');
  addBooking.run(3, 'Haircut', '2027-01-15', null);
  // admin (user 1): booking 5
  addBooking.run(1, 'Server maintenance window', '2027-01-20', 'Internal only');

  return db;
}

module.exports = { createDb };
