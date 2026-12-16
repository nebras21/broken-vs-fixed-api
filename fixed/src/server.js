// ✅ FIXED VERSION.
// Load fixed/.env (if present) BEFORE reading the config.
require('dotenv').config({ path: require('path').join(__dirname, '..', '.env'), quiet: true });

const { createApp } = require('./app');
const config = require('./config');

const { app } = createApp();

// Bind to 127.0.0.1 only: this is a local learning project.
app.listen(config.PORT, config.HOST, () => {
  console.log(`✅ FIXED API listening on http://${config.HOST}:${config.PORT}  (localhost only)`);
});
