// One test suite, two targets.
//
//   npm run test:vulnerable   -> the FLAW tests FAIL  (each failure = a flaw is real)
//   npm run test:fixed        -> every test PASSES    (each pass = a fix is proven)
//
// Each test attacks the app the way an attacker would, then asserts what a SECURE
// app must do. The "baseline" tests at the bottom pass on BOTH apps: they show that
// the fixes did not break normal behaviour (and that the suite is not just failing
// for the sake of it).

const request = require('supertest');
const jwt = require('jsonwebtoken');
const { TARGET, createApp } = require('./helpers');

const PASSWORDS = {
  admin: 'admin-pass-123',
  alice: 'alice-pass-123',
  bob: 'bob-pass-123',
};

let app;
let db;

// A brand-new app (fresh in-memory DB, fresh rate-limit counters) for every test,
// so tests cannot influence each other.
beforeEach(() => {
  ({ app, db } = createApp());
});
afterEach(() => {
  db.close();
});

const login = (username, password) =>
  request(app).post('/auth/login').send({ username, password });

async function tokenFor(username) {
  const res = await login(username, PASSWORDS[username]);
  expect(res.status).toBe(200);
  return res.body.token;
}

const userId = (username) =>
  db.prepare('SELECT id FROM users WHERE username = ?').get(username).id;

// -----------------------------------------------------------------------------
describe(`[${TARGET}] FLAW 1 - BOLA / IDOR (OWASP API1:2023)`, () => {
  test('bob cannot read alice\'s booking by guessing its id', async () => {
    const aliceToken = await tokenFor('alice');
    const mine = await request(app).get('/bookings').set('Authorization', `Bearer ${aliceToken}`);
    const aliceBookingId = mine.body[0].id;

    const bobToken = await tokenFor('bob');
    const res = await request(app)
      .get(`/bookings/${aliceBookingId}`)
      .set('Authorization', `Bearer ${bobToken}`);

    expect([403, 404]).toContain(res.status);
    expect(res.body).not.toHaveProperty('notes'); // alice's private data must not leak
  });
});

// -----------------------------------------------------------------------------
describe(`[${TARGET}] FLAW 2 - Broken function level authorization (OWASP API5:2023)`, () => {
  test('a normal user gets 403 on the admin delete endpoint', async () => {
    const bobToken = await tokenFor('bob');
    const aliceId = userId('alice');

    const res = await request(app)
      .delete(`/admin/users/${aliceId}`)
      .set('Authorization', `Bearer ${bobToken}`);

    expect(res.status).toBe(403);
    // ...and alice must still exist.
    expect(db.prepare('SELECT 1 FROM users WHERE id = ?').get(aliceId)).toBeTruthy();
  });
});

// -----------------------------------------------------------------------------
describe(`[${TARGET}] FLAW 3 - Broken authentication (OWASP API2:2023)`, () => {
  test('3a: stored passwords are bcrypt hashes, not plain text', () => {
    const row = db.prepare('SELECT * FROM users WHERE username = ?').get('alice');
    // The vulnerable app calls the column "password", the fixed app "password_hash".
    const stored = row.password_hash ?? row.password;

    expect(stored).not.toBe(PASSWORDS.alice);
    expect(stored).toMatch(/^\$2[aby]\$\d{2}\$.{53}$/); // bcrypt format
  });

  test('3b: the 6th rapid login attempt is rate-limited (HTTP 429)', async () => {
    const statuses = [];
    for (let i = 0; i < 6; i++) {
      const res = await login('alice', `wrong-guess-${i}`);
      statuses.push(res.status);
    }
    // 5 allowed wrong guesses (401), then blocked (429).
    expect(statuses).toEqual([401, 401, 401, 401, 401, 429]);
  });
});

// -----------------------------------------------------------------------------
describe(`[${TARGET}] FLAW 4 - SQL injection in login (classic injection, OWASP Top 10 web list)`, () => {
  test.each([
    ['tautology in the password field', { username: 'alice', password: "' OR '1'='1" }],
    ['comment-out of the password check', { username: "admin' --", password: 'anything' }],
  ])('injection payload is rejected: %s', async (_name, payload) => {
    const res = await login(payload.username, payload.password);

    expect(res.status).toBe(401);
    expect(res.body).not.toHaveProperty('token');
  });
});

// -----------------------------------------------------------------------------
describe(`[${TARGET}] FLAW 5 - Excessive data exposure (OWASP API3:2023)`, () => {
  test('GET /users/me does not expose password or internal fields', async () => {
    const token = await tokenFor('alice');
    const res = await request(app).get('/users/me').set('Authorization', `Bearer ${token}`);

    expect(res.status).toBe(200);
    expect(res.body).not.toHaveProperty('password');
    expect(res.body).not.toHaveProperty('password_hash');
    expect(res.body).not.toHaveProperty('role');
    expect(res.body).not.toHaveProperty('internal_note');
    // Explicit allow-list: exactly these fields and nothing else.
    expect(Object.keys(res.body).sort()).toEqual(['id', 'username']);
  });
});

// -----------------------------------------------------------------------------
describe(`[${TARGET}] FLAW 6 (bonus) - Hardcoded JWT secret (OWASP API2:2023)`, () => {
  test('a token forged with the well-known hardcoded secret is rejected', async () => {
    // Attacker who read the source code signs a token claiming to be user 1 (admin).
    const forged = jwt.sign({ sub: '1' }, 'secret123', { expiresIn: '1h' });

    const res = await request(app).get('/users/me').set('Authorization', `Bearer ${forged}`);

    expect(res.status).toBe(401);
  });

  test('the app refuses to start without JWT_SECRET from the environment', () => {
    const saved = process.env.JWT_SECRET;
    delete process.env.JWT_SECRET;
    try {
      jest.isolateModules(() => {
        expect(() => require(`../${TARGET}/src/config`)).toThrow(/JWT_SECRET/);
      });
    } finally {
      process.env.JWT_SECRET = saved;
    }
  });
});

// -----------------------------------------------------------------------------
// Baseline: normal behaviour that must work on BOTH apps (passes everywhere).
describe(`[${TARGET}] Baseline - legitimate use still works`, () => {
  test('a user can log in and read their own booking', async () => {
    const token = await tokenFor('alice');
    const list = await request(app).get('/bookings').set('Authorization', `Bearer ${token}`);
    expect(list.status).toBe(200);
    expect(list.body.length).toBeGreaterThan(0);

    const one = await request(app)
      .get(`/bookings/${list.body[0].id}`)
      .set('Authorization', `Bearer ${token}`);
    expect(one.status).toBe(200);
    expect(one.body.title).toBe(list.body[0].title);
  });

  test('GET /bookings only lists the caller\'s own bookings', async () => {
    const token = await tokenFor('bob');
    const res = await request(app).get('/bookings').set('Authorization', `Bearer ${token}`);
    const bobId = userId('bob');
    expect(res.body.length).toBeGreaterThan(0);
    expect(res.body.every((b) => b.user_id === bobId)).toBe(true);
  });

  test('a user can create a booking', async () => {
    const token = await tokenFor('bob');
    const res = await request(app)
      .post('/bookings')
      .set('Authorization', `Bearer ${token}`)
      .send({ title: 'Massage', date: '2027-03-01' });
    expect(res.status).toBe(201);
    expect(res.body.title).toBe('Massage');
  });

  test('an admin can delete a user', async () => {
    const adminToken = await tokenFor('admin');
    const bobId = userId('bob');
    const res = await request(app)
      .delete(`/admin/users/${bobId}`)
      .set('Authorization', `Bearer ${adminToken}`);
    expect(res.status).toBe(204);
  });

  test('wrong password is rejected with 401', async () => {
    const res = await login('alice', 'definitely-wrong');
    expect(res.status).toBe(401);
  });

  test('registering a new user works and the new user can log in', async () => {
    const reg = await request(app)
      .post('/auth/register')
      .send({ username: 'carol', password: 'carol-pass-123' });
    expect(reg.status).toBe(201);
    const res = await login('carol', 'carol-pass-123');
    expect(res.status).toBe(200);
    expect(res.body.token).toBeTruthy();
  });

  test('requests without a token are rejected with 401', async () => {
    const res = await request(app).get('/users/me');
    expect(res.status).toBe(401);
  });
});
