// ⚠️  VULNERABLE VERSION - FOR LOCAL LEARNING ONLY. NEVER DEPLOY THIS.
//
// FLAW #6 (bonus) - hardcoded JWT secret (OWASP API2: Broken Authentication).
// The secret that signs every login token is written in the source code.
// Anyone who can read the code (a public repo, a leaked backup, a former
// colleague) can forge a valid token for ANY user, including the admin.

module.exports = {
  JWT_SECRET: 'secret123',
  JWT_EXPIRES_IN: '1h',
  // Localhost only: this app must never be reachable from the network.
  HOST: '127.0.0.1',
  PORT: 3001,
};
