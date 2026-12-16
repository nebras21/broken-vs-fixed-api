// ✅ FIXED VERSION.
//
// FIX #6 (bonus) - the JWT secret comes from the environment, never from source code.
// The app refuses to start if it is missing or too short, so a weak default can
// never slip into production by accident. See ../.env.example.
//
// (The .env file itself is loaded in server.js, not here, so that this module only
// reads process.env and is easy to test.)

const secret = process.env.JWT_SECRET;

if (!secret || secret.length < 32) {
  throw new Error(
    'JWT_SECRET is missing or too short (minimum 32 characters). ' +
      'Run `npm run setup` or copy fixed/.env.example to fixed/.env and set a long random value.'
  );
}

module.exports = {
  JWT_SECRET: secret,
  JWT_EXPIRES_IN: '1h',
  // Work factor for bcrypt. 10 is a common default; tests lower it to run faster.
  BCRYPT_ROUNDS: Number(process.env.BCRYPT_ROUNDS) || 10,
  // Localhost only for this learning project.
  HOST: '127.0.0.1',
  PORT: 3002,
};
