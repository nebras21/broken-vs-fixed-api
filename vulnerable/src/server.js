// ⚠️  VULNERABLE VERSION - FOR LOCAL LEARNING ONLY. NEVER DEPLOY THIS.
const { createApp } = require('./app');
const config = require('./config');

const { app } = createApp();

// Bind to 127.0.0.1 ONLY, so the app is not reachable from other machines.
app.listen(config.PORT, config.HOST, () => {
  console.log(`⚠️  VULNERABLE API listening on http://${config.HOST}:${config.PORT}  (localhost only)`);
  console.log('    Intentionally insecure. Do not expose it to a network or deploy it.');
});
