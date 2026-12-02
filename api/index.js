const { createApp } = require('../server/app');

const app = createApp();

// Only bind a local port outside Vercel / production serverless execution
if (
  require.main === module &&
  process.env.NODE_ENV !== 'production' &&
  !process.env.VERCEL
) {
  const port = Number(process.env.PORT || 3000);
  app.listen(port, () => {
    console.log(`Secure Portal API running locally on http://localhost:${port}`);
  });
}

module.exports = app;
