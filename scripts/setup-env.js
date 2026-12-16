// Creates fixed/.env with a random JWT secret if it does not exist yet.
// Safe to run many times: it never overwrites an existing file.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const envPath = path.join(__dirname, '..', 'fixed', '.env');

if (fs.existsSync(envPath)) {
  console.log('fixed/.env already exists, leaving it untouched.');
} else {
  const secret = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(envPath, `JWT_SECRET=${secret}\n`);
  console.log('Created fixed/.env with a new random JWT_SECRET (git-ignored).');
}
