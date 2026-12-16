// Picks which app the test suite attacks:
//   TARGET=vulnerable  -> ../vulnerable/src/app   (tests are EXPECTED to fail)
//   TARGET=fixed       -> ../fixed/src/app        (tests are EXPECTED to pass)
// Default is "fixed".
const TARGET = process.env.TARGET || 'fixed';

if (!['vulnerable', 'fixed'].includes(TARGET)) {
  throw new Error(`TARGET must be "vulnerable" or "fixed", got "${TARGET}"`);
}

const { createApp } = require(`../${TARGET}/src/app`);

module.exports = { TARGET, createApp };
