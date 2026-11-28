const express = require('express');
const { handleMcp } = require('./mcp');
const { router } = require('./web');
const { api } = require('./api');
const { seed } = require('./seed');

const app = express();
app.set('trust proxy', true);
app.disable('x-powered-by');

app.get('/health', (req, res) => res.json({ ok: true, ai_inside: false }));

// MCP endpoint for the customer's Claude. JSON body, no cookies.
app.all('/mcp/:token', express.json({ limit: '2mb' }), handleMcp);

app.use('/api/v1', api);

app.use(express.urlencoded({ extended: false, limit: '2mb' }));
app.use((req, res, next) => {
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  next();
});
app.use(router);

if (seed(process.env.RESET_DEMO_ON_START === '1')) console.log('Seeded demo data.');
require('./jobs').start();

const port = Number(process.env.PORT || 3000);
app.listen(port, () => console.log(`PayeeLock on :${port}`));
