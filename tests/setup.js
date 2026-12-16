// Runs before every test file.
// The fixed app refuses to start without a strong JWT_SECRET, so the tests provide a
// throwaway one. A low bcrypt work factor keeps the suite fast (production uses 10).
process.env.JWT_SECRET =
  process.env.JWT_SECRET || 'test-only-secret-0123456789abcdef0123456789abcdef';
process.env.BCRYPT_ROUNDS = process.env.BCRYPT_ROUNDS || '4';
