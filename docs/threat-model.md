# Threat model: Broken vs Fixed API

*Written before any exploit was run: step 1 of the method (model → exploit → fix → verify). Authored by the AI assistant; see the README, "How this was made".*

This is a one-page threat model for a small booking API. It exists so that the attacks run later are not random: each one comes from a threat identified first.

## 1. What is being protected (assets)

| Asset | Why it matters |
|---|---|
| **User accounts and credentials** | If someone takes over an account, they act as that person. Passwords are also reused on other sites. |
| **Bookings** (title, date, private notes) | Contain private data (e.g. a medical appointment, a passport note). Must only be visible to their owner. |
| **Admin functions** (delete a user) | Destructive. Must only be usable by an administrator. |
| **The token-signing secret** | Whoever holds it can create a valid login for any user. |

## 2. Who might attack (attackers)

| Attacker | What they can do | Assumption |
|---|---|---|
| **A. Anonymous outsider** | Send any HTTP request, register a free account, guess passwords. | Has no account yet. |
| **B. Logged-in user abusing access** (e.g. *bob*) | Everything A can do, plus call every endpoint with a valid token and change ids in URLs. | Is a normal user, not an admin. |
| **C. Someone who has read the source code** (public repo, leaked backup) | Knows every hardcoded value in the code. | Sees whatever is committed. |

## 3. Entry points and trust boundaries

| Entry point | Who may call it | Input that crosses a trust boundary |
|---|---|---|
| `POST /auth/register` | anyone | username, password |
| `POST /auth/login` | anyone | username, password → returns a JWT |
| `GET /users/me` | logged-in user | token |
| `GET /bookings`, `POST /bookings` | logged-in user | token, JSON body |
| `GET /bookings/:id` | logged-in user, **owner only** | token, **id in the URL** |
| `DELETE /admin/users/:id` | **admin only** | token, id in the URL |

**Trust boundaries**

1. **Client ↔ API.** Everything coming from the client is untrusted: body, URL ids, headers. The JWT is the only proof of identity, and it is only as good as its secret.
2. **API ↔ database.** User input must reach SQLite as *data*, never as part of the SQL text.
3. **Source code ↔ secrets.** Anything committed to the repository must be assumed public.

## 4. Threats (STRIDE) mapped to OWASP

STRIDE = **S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure, **D**enial of service, **E**levation of privilege.

| # | Threat | Entry point | Attacker | STRIDE | OWASP reference |
|---|---|---|---|---|---|
| 1 | Bob changes the id in the URL and reads Alice's private booking | `GET /bookings/:id` | B | Information disclosure | API1:2023 Broken Object Level Authorization (BOLA) |
| 2 | Bob (not an admin) calls the admin endpoint and deletes users | `DELETE /admin/users/:id` | B | Elevation of privilege | API5:2023 Broken Function Level Authorization |
| 3a | Anyone who reads the database sees every password in clear text | users table | B, C | Information disclosure | API2:2023 Broken Authentication |
| 3b | Unlimited login attempts let an attacker guess passwords | `POST /auth/login` | A | Spoofing | API2:2023 Broken Authentication |
| 4 | SQL injection in the login query logs the attacker in without a password | `POST /auth/login` | A | Spoofing, Tampering, Elevation of privilege | Injection (classic OWASP Top 10 web list; not in the API Top 10) |
| 5 | `GET /users/me` returns the whole database row, including the password | `GET /users/me` | A (after any login), B | Information disclosure | API3:2023 Broken Object Property Level Authorization (excessive data exposure) |
| 6 | Token secret hardcoded in source: attacker signs a token for the admin | every authenticated endpoint | C | Spoofing, Elevation of privilege | API2:2023 Broken Authentication |

## 5. Planned mitigations (verified later by tests)

| # | Planned fix | How it will be proven |
|---|---|---|
| 1 | Query bookings by `id` **and** owner; answer 404 for someone else's | Test: bob requesting alice's booking is refused |
| 2 | `requireAdmin` middleware that checks the role stored in the database | Test: a normal user gets 403 |
| 3a | Store bcrypt hashes only | Test: stored value matches the bcrypt format |
| 3b | Rate limit login: 5 attempts per minute | Test: the 6th rapid attempt gets 429 |
| 4 | Parameterized queries | Test: both injection payloads get 401 |
| 5 | Build the response from an explicit allow-list of fields | Test: body has exactly `id` and `username` |
| 6 | Secret from an environment variable, app refuses to start without it | Test: a token forged with the old secret is rejected; startup fails without the variable |

## 6. Out of scope (on purpose)

This is a learning project, not a full security review. Not covered: HTTPS/TLS, password-strength rules, account lockout and password reset, refresh tokens and logout, CSRF/CORS, logging and monitoring, denial of service beyond login throttling, and infrastructure.
