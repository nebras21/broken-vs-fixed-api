# Broken vs Fixed API

[![CI](https://github.com/nebras21/broken-vs-fixed-api/actions/workflows/ci.yml/badge.svg)](https://github.com/nebras21/broken-vs-fixed-api/actions/workflows/ci.yml)
[![CodeQL](https://github.com/nebras21/broken-vs-fixed-api/actions/workflows/codeql.yml/badge.svg)](https://github.com/nebras21/broken-vs-fixed-api/actions/workflows/codeql.yml)
[![Dependabot](https://img.shields.io/badge/dependabot-enabled-blue?logo=dependabot)](.github/dependabot.yml)

**A small booking API built twice, once with five deliberate OWASP API Security flaws and once fixed, where one test suite fails on the first and passes on the second.**

What this demonstrates:

1. **Threat modelling**: the [threat model](docs/threat-model.md) (assets, attackers, STRIDE, OWASP mapping) was written before any exploit.
2. **Exploitation**: each flaw is attacked with a request in the [Postman collection](postman/), so the risk is shown, not just described.
3. **Remediation**: each fix is a small, commented change; [`docs/vulnerable-vs-fixed.diff`](docs/vulnerable-vs-fixed.diff) shows all of them at once.
4. **Verification**: the same automated test suite is run against both apps. A fix only counts once its test turns from red to green.

## Results

| # | Flaw | OWASP reference | Exploited? | Fixed? | Test that proves the fix |
|---|---|---|---|---|---|
| 1 | Any user can read any booking (BOLA / IDOR) | API1:2023 | ✅ | ✅ | `bob cannot read alice's booking by guessing its id` |
| 2 | Normal user can call the admin delete endpoint | API5:2023 | ✅ | ✅ | `a normal user gets 403 on the admin delete endpoint` |
| 3a | Passwords stored in plain text | API2:2023 | ✅ | ✅ | `3a: stored passwords are bcrypt hashes, not plain text` |
| 3b | Unlimited login attempts | API2:2023 | ✅ | ✅ | `3b: the 6th rapid login attempt is rate-limited (HTTP 429)` |
| 4 | SQL injection in login | Injection (OWASP Top 10 web list) | ✅ | ✅ | `injection payload is rejected` (2 payloads) |
| 5 | `/users/me` returns the whole DB row | API3:2023 | ✅ | ✅ | `GET /users/me does not expose password or internal fields` |
| 6 | Hardcoded JWT secret (bonus) | API2:2023 | ✅ | ✅ | `a token forged with the well-known hardcoded secret is rejected`, `the app refuses to start without JWT_SECRET...` |

Test results from this repository (full logs in [`docs/test-output/`](docs/test-output/)):

| Target | Command | Result |
|---|---|---|
| Vulnerable | `npm run test:vulnerable` | **9 failed**, 7 passed (the 9 failures are the flaws; the 7 passes are normal behaviour) |
| Fixed | `npm run test:fixed` | **16 passed** |

## Run it in 3 commands

Requires Node.js 22 or newer (the SQLite driver ships prebuilt binaries for it; no compiler needed). Everything runs on your own machine.

```bash
npm install
npm run test:vulnerable   # expected: FAILS  (proves the flaws exist)
npm run test:fixed        # expected: PASSES (proves the fixes work)
```

`TARGET=vulnerable npm test` / `TARGET=fixed npm test` also work on macOS/Linux; the `test:*` scripts do the same on Windows.

To attack the apps yourself in Postman:

```bash
npm run start:vulnerable   # http://127.0.0.1:3001  (terminal 1)
npm run start:fixed        # http://127.0.0.1:3002  (terminal 2; creates fixed/.env with a random secret on first run)
```

Import [`postman/broken-vs-fixed-api.postman_collection.json`](postman/broken-vs-fixed-api.postman_collection.json), then run folder **A** (vulnerable: every attack should succeed) and folder **B** (fixed: every attack should be blocked) with the Collection Runner. Restart the fixed server before re-running folder B, because the login limit (5 per minute) will still be active.

Demo accounts (seed data, re-created on every start): `admin / admin-pass-123`, `alice / alice-pass-123`, `bob / bob-pass-123`.

## The apps

A mini booking API: `POST /auth/register`, `POST /auth/login` (returns a JWT), `GET /users/me`, `GET|POST /bookings`, `GET /bookings/:id`, `DELETE /admin/users/:id` (admin only). Node.js, Express, SQLite (`better-sqlite3`), tests with Jest and Supertest.

The two apps are deliberately identical except for the fixes, so they can be compared line by line:

```
vulnerable/   the app WITH the flaws   (port 3001)
fixed/        the same app, fixed      (port 3002)
tests/        one suite, run against either app with TARGET=vulnerable|fixed
postman/      collection with every attack request and an assertion for each
docs/         threat model, test logs, vulnerable-vs-fixed diff
```

## The flaws, one by one

Each section: what it is, the attack, the fix, the proof. The request/response bodies below were captured from the running apps.

### 1. BOLA / IDOR: reading someone else's booking (API1:2023)

**What it is.** The API checks that you are logged in, but not that the object you ask for belongs to you. Changing the id in the URL is enough.

**The attack.** Log in as bob, then ask for booking 1, which belongs to alice:

```http
GET http://127.0.0.1:3001/bookings/1
Authorization: Bearer <bob's token>
```
```json
200 OK
{"id":1,"user_id":2,"title":"Dentist appointment","date":"2027-01-10","notes":"Private: root canal treatment"}
```

**The fix.** The query only matches bookings owned by the caller. Someone else's booking gets the same 404 as one that does not exist, so ids cannot be probed.

```diff
-    const booking = db.prepare('SELECT * FROM bookings WHERE id = ?').get(req.params.id);
+    const booking = db
+      .prepare('SELECT * FROM bookings WHERE id = ? AND user_id = ?')
+      .get(req.params.id, req.user.id);
```

**The proof.** On the fixed app the same request returns `404 {"error":"Booking not found"}`. Test: `bob cannot read alice's booking by guessing its id` (red on vulnerable, green on fixed).

### 2. Broken function level authorization: a normal user deletes accounts (API5:2023)

**What it is.** The admin endpoint verifies that the caller is logged in but not that the caller is an admin.

**The attack.** Bob, a normal user, deletes another user:

```http
DELETE http://127.0.0.1:3001/admin/users/{id}
Authorization: Bearer <bob's token>
```
```
204 No Content        (the user is gone)
```

**The fix.** A `requireAdmin` middleware, using the role stored in the database (not anything the client sends).

```diff
+  function requireAdmin(req, res, next) {
+    if (req.user.role !== 'admin') {
+      return res.status(403).json({ error: 'Admin role required' });
+    }
+    next();
+  }
...
-  app.delete('/admin/users/:id', authenticate, (req, res) => {
+  app.delete('/admin/users/:id', authenticate, requireAdmin, (req, res) => {
```

**The proof.** The fixed app answers `403`. Test: `a normal user gets 403 on the admin delete endpoint`, which also checks that the user still exists.

### 3. Broken authentication: plain-text passwords and unlimited guesses (API2:2023)

**What it is.** Two problems in one: (a) passwords are stored exactly as typed, so a database leak exposes every password; (b) nothing limits login attempts, so an attacker can try a wordlist.

**The attack.** The Postman request sends guess #1 and its test script sends five more from a small wordlist. On the vulnerable app the statuses are `401, 401, 401, 401, 401, 200`: no throttling, and the right password (the last guess) is accepted. Flaw 5 below shows the plain-text password in an API response.

**The fix.** bcrypt hashes (via `bcryptjs`) and a rate limit of 5 login attempts per minute per IP (`express-rate-limit`).

```diff
-    const info = db.prepare("INSERT INTO users (username, password, role) VALUES (?, ?, 'user')")
-      .run(username, password);
+    const passwordHash = await bcrypt.hash(password, config.BCRYPT_ROUNDS);
+    const info = db.prepare("INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'user')")
+      .run(username, passwordHash);
...
+  const loginLimiter = rateLimit({ windowMs: 60 * 1000, limit: 5, ... });
-  app.post('/auth/login', (req, res) => {
+  app.post('/auth/login', loginLimiter, async (req, res) => {
```

**The proof.** On the fixed app the same six attempts return `401, 401, 429, 429, 429, 429` in the Postman run (some of the 5-per-minute budget was already used by the setup logins), and the password is never accepted. Tests: `3a: stored passwords are bcrypt hashes...` and `3b: the 6th rapid login attempt is rate-limited (HTTP 429)`.

### 4. SQL injection in login (classic injection)

**What it is.** The login query is built by string concatenation, so characters typed into the form become part of the SQL. (Injection belongs to the OWASP Top 10 for web applications rather than the API-specific list; it is included here as a classic API risk.)

**The attack.** Username `alice`, password `' OR '1'='1`:

```sql
SELECT * FROM users WHERE username = 'alice' AND password = '' OR '1'='1'
```

The `OR '1'='1'` is always true, so every row matches and the database returns the first one, which is the **admin**. The response is `200` with a token whose payload says `"sub":"1"` (user id 1, the admin), although the request contained only alice's name and no valid password.

**The fix.** A parameterized query: the input is sent as data, so quotes and keywords in it have no special meaning. The password is then checked against the bcrypt hash.

```diff
-    const sql = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'";
-    user = db.prepare(sql).get();
+    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
```

**The proof.** The fixed app returns `401 {"error":"Invalid credentials"}`. Test: `injection payload is rejected` runs two payloads (`' OR '1'='1` in the password, and `admin' --` in the username).

### 5. Excessive data exposure: `/users/me` returns everything (API3:2023)

**What it is.** The endpoint returns the whole database row instead of only what the client needs.

**The attack.** Alice calls `GET /users/me` on the vulnerable app:

```json
{"id":2,"username":"alice","password":"alice-pass-123","role":"user","internal_note":"VIP customer, 20% discount","created_at":"2026-12-16 13:52:17"}
```

The plain-text password and an internal note are exposed.

**The fix.** Build the response from an explicit allow-list of fields.

```diff
-    res.json(req.user);
+    const { id, username } = req.user;
+    res.json({ id, username });
```

**The proof.** The fixed app returns `{"id":2,"username":"alice"}`. Test: `GET /users/me does not expose password or internal fields`, which also requires the keys to be exactly `id` and `username`.

### 6. (Bonus) Hardcoded JWT secret (API2:2023)

**What it is.** The secret that signs login tokens (`secret123`) is written in the source code. Anyone who reads the code can sign a token for any user.

**The attack.** Sign `{"sub":"1"}` with `secret123` (any JWT tool, or `jsonwebtoken`) and call `GET /users/me` with it. The vulnerable app answers `200` and returns the admin's row, without any login. The Postman collection contains such a token.

**The fix.** The secret comes from the environment (`fixed/.env`, see [`fixed/.env.example`](fixed/.env.example)). The app refuses to start without a secret of at least 32 characters, and tokens are pinned to HS256.

```diff
-  JWT_SECRET: 'secret123',
+const secret = process.env.JWT_SECRET;
+if (!secret || secret.length < 32) { throw new Error('JWT_SECRET is missing or too short ...'); }
```

**The proof.** The forged token gets `401` on the fixed app. Tests: `a token forged with the well-known hardcoded secret is rejected` and `the app refuses to start without JWT_SECRET from the environment`.

## Automated checks

- **CI** ([`ci.yml`](.github/workflows/ci.yml)): on every push, the suite must pass on the fixed app **and must fail on the vulnerable app**. The second check guards against tests that quietly stop detecting the flaws.
- **Dependabot** ([`dependabot.yml`](.github/dependabot.yml)): weekly update PRs for npm packages and GitHub Actions.
- **CodeQL** ([`codeql.yml`](.github/workflows/codeql.yml)): GitHub code scanning on push, pull request and weekly. It is expected to raise alerts on the intentionally vulnerable code in `vulnerable/`; the `fixed/` app is the one that should be clean. See the repository's Security tab for the actual findings.

## What I learned

- **Being logged in is not the same as being allowed.** Flaws 1 and 2 were logged-in users doing things they shouldn't. The server must check the owner of each object and the role for each function, not only that a token exists.
- **A fix is only a claim until a test proves it.** The same tests fail on the vulnerable app and pass on the fixed one, which shows each change really closes its hole.
- **One bad query can break everything.** The SQL injection logs an attacker in as the admin without a password, because the input was joined into the SQL text. Passing it as a parameter removes the problem.
- **Security controls have limits.** The rate limiter lives in one server's memory and counts per IP. It would not work across several servers, which is a distributed-systems problem.

## Limitations

- A learning project that demonstrates a method on five (plus one) flaws. It is **not** a penetration test and not a claim that the fixed app is "secure": it only means these specific flaws are fixed and tested.
- Not covered: HTTPS/TLS, password-strength rules, account lockout, password reset, refresh tokens and logout, CORS/CSRF, audit logging, monitoring, and denial of service beyond login throttling.
- The login rate limit keeps its counters in the memory of one process and counts per IP address, so it would not hold across several server instances (a shared store such as Redis would be needed) and can be bypassed by an attacker with many addresses. The database is in-memory and reset on every start.
- The tests exercise the API in-process with Supertest; they do not test deployment, network configuration or other infrastructure.

## How this was made

An AI assistant (Claude) wrote the code, the tests, the threat model and the documentation. I then ran both test suites (`test:vulnerable` and `test:fixed`), ran the Postman collection against both apps, ran each attack once by hand, and reviewed the code.

## ⚠️ Safety warning

`vulnerable/` is **intentionally insecure**. Never deploy it, never expose it to a network, never reuse its code in a real project. It binds to `127.0.0.1` only, on purpose. Only run these attacks against your own local copy, and never against systems you do not own or have explicit permission to test.

License: [MIT](LICENSE).
