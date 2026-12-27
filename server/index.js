import express from 'express';
import cors from 'cors';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PORT } from './config.js';
import { initSchema, cleanupStuckJobs } from './db.js';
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
  app.use(cors());
  app.use(express.json({ limit: '5mb' }));

  app.get('/api/health', (req, res) => {
    res.json({ status: 'ok', time: new Date().toISOString() });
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

  app.listen(PORT, () => {
    console.log(`Shellkode Security Audit server running at http://localhost:${PORT}`);
    // Pre-warm Prowler CLI detection in the background so UI status loads immediately
    getProwlerStatus(true)
      .then((s) => console.log(s.installed ? `Prowler CLI detected: ${s.version} (${s.bin})` : 'Prowler CLI not found'))
      .catch(() => {});
  });
}

start().catch((err) => {
  console.error('Failed to start Shellkode Security Audit server:', err);
  process.exit(1);
});
