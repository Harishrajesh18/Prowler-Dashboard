import express from 'express';
import cors from 'cors';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PORT } from './config.js';
import { initSchema, cleanupStuckJobs, db } from './db.js';
import { seedIfEmpty } from './seed.js';
import { syncAllSchedules } from './services/scheduler.js';
import { getProwlerStatus } from './services/scanner.js';
import apiRouter from './routes/api.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const distDir = path.join(__dirname, '..', 'dist');

async function start() {
  initSchema();
  cleanupStuckJobs();
  await seedIfEmpty();
  syncAllSchedules();

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  // Baseline security headers (SAMEORIGIN allows in-app HTML report iframe previews)
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    next();
  });

  const allowedOrigins = (process.env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  app.use(
    cors(
      allowedOrigins.length > 0
        ? {
            origin: (origin, cb) => {
              if (!origin || allowedOrigins.includes(origin)) return cb(null, true);
              return cb(new Error('CORS origin not allowed'));
            },
          }
        : {}
    )
  );
  app.use(express.json({ limit: '5mb' }));

  app.get('/api/health', (req, res) => {
    try {
      db.prepare('SELECT 1').get();
      res.json({ status: 'ok', time: new Date().toISOString() });
    } catch {
      res.status(503).json({ status: 'error', error: 'Database unavailable' });
    }
  });

  app.use('/api', apiRouter);

  // Serve built React frontend in production
  if (fs.existsSync(distDir)) {
    app.use(
      express.static(distDir, {
        setHeaders: (res, filePath) => {
          if (filePath.endsWith('index.html')) {
            res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
          }
        },
      })
    );
    app.get(/^(?!\/api).*/, (req, res) => {
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  // Global error handler (never leaks stack traces in production)
  app.use((err, req, res, _next) => {
    const status = err?.status || (err?.type === 'entity.parse.failed' ? 400 : 500);
    const message =
      process.env.NODE_ENV === 'production' && status >= 500
        ? 'Internal server error'
        : err?.message || 'Unexpected error';
    if (status >= 500) {
      console.error(`[ERROR] ${req.method} ${req.path}:`, err?.message || err);
    }
    res.status(status).json({ error: message });
  });

  const server = app.listen(PORT, () => {
    console.log(`Shellkode Security Audit server running at http://localhost:${PORT}`);
    // Pre-warm Prowler CLI detection in the background so UI status loads immediately
    getProwlerStatus(true)
      .then((s) => console.log(s.installed ? `Prowler CLI detected: ${s.version} (${s.bin})` : 'Prowler CLI not found'))
      .catch(() => {});
  });

  const shutdown = (signal) => {
    console.log(`Received ${signal}; shutting down gracefully...`);
    server.close(() => {
      try {
        db.close();
      } catch {
        // ignore
      }
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10000).unref();
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

start().catch((err) => {
  console.error('Failed to start Shellkode Security Audit server:', err);
  process.exit(1);
});
