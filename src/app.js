const express = require('express');
const helmet = require('helmet');
const authRoutes = require('./routes/auth');

const app = express();

app.use(helmet());                          // security headers
app.use(express.json({ limit: '10kb' }));   // refuse big requests

app.get('/health', (req, res) => res.json({ status: 'ok' }));
app.use('/auth', authRoutes);

app.use((req, res) => res.status(404).json({ error: 'Not found.' }));

// Never show error details to users
app.use((err, req, res, next) => {
  if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Invalid JSON.' });
  if (err.type === 'entity.too.large') return res.status(413).json({ error: 'Request too large.' });
  console.error(err);
  return res.status(500).json({ error: 'Something went wrong.' });
});

module.exports = app;