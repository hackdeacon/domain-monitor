import http from 'node:http';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import {
  CONFIG_PATH,
  loadConfig,
  normalizeDomain,
  removeDomainFromConfig,
  saveRawConfig,
  upsertDomainInConfig,
} from './src/config.js';
import { loadCache, saveCache } from './src/cache.js';
import { scanDomain, scanDomainsWithConcurrency } from './src/scanner.js';
import { queryWhoisRaw } from './src/collectors/rdap.js';

const PORT = Number(process.env.PORT) || 3456;
const HOST = process.env.HOST || '127.0.0.1';
const PUBLIC_DIR = path.resolve(process.cwd(), 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

let cache = {};
let scanState = {
  running: false,
  completed: 0,
  total: 0,
  currentDomains: [],
  lastFullScanAt: null,
};
const sseClients = new Set();
let refreshTimer = null;

function broadcastEvent(eventName, payload) {
  const data = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const res of sseClients) {
    try {
      res.write(data);
    } catch {
      sseClients.delete(res);
    }
  }
}

function sendJson(res, statusCode, body) {
  const json = JSON.stringify(body);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(json);
}

async function readJsonBody(req) {
  const chunks = [];
  for await (const chunk of req) {
    chunks.push(chunk);
  }
  const text = Buffer.concat(chunks).toString('utf8');
  return text ? JSON.parse(text) : {};
}

async function buildDashboardPayload() {
  const config = await loadConfig();
  const items = config.domains.map((entry) => ({
    ...entry,
    data: cache[entry.domain] || null,
  }));

  return {
    config: {
      configPath: config.configPath,
      refreshIntervalMinutes: config.refreshIntervalMinutes,
      alertThresholds: config.alertThresholds,
      rawText: config.rawText,
    },
    scanState,
    domains: items,
  };
}

async function runBatchScan(targetDomains) {
  if (scanState.running || targetDomains.length === 0) return;

  scanState = {
    running: true,
    completed: 0,
    total: targetDomains.length,
    currentDomains: targetDomains,
    lastFullScanAt: scanState.lastFullScanAt,
  };
  broadcastEvent('scan_start', scanState);

  try {
    await scanDomainsWithConcurrency(targetDomains, 3, async ({ completed, total, domain, result, error }) => {
      if (result) {
        cache[domain] = result;
        await saveCache(cache);
      }
      scanState.completed = completed;
      scanState.total = total;
      broadcastEvent('scan_progress', {
        completed,
        total,
        domain,
        error: error || null,
      });
    });
    scanState.lastFullScanAt = new Date().toISOString();
  } finally {
    scanState.running = false;
    scanState.currentDomains = [];
    broadcastEvent('scan_complete', scanState);
  }
}

async function runSingleScan(domain) {
  const clean = normalizeDomain(domain);
  if (!clean) throw new Error('无效的域名');
  broadcastEvent('scan_start', { running: true, completed: 0, total: 1, currentDomains: [clean] });
  try {
    const result = await scanDomain(clean);
    cache[clean] = result;
    await saveCache(cache);
    broadcastEvent('scan_progress', { completed: 1, total: 1, domain: clean, error: null });
    return result;
  } finally {
    broadcastEvent('scan_complete', scanState);
  }
}

async function resetAutoRefreshTimer() {
  if (refreshTimer) {
    clearInterval(refreshTimer);
    refreshTimer = null;
  }
  const config = await loadConfig();
  const intervalMs = Math.max(1, config.refreshIntervalMinutes) * 60 * 1000;
  refreshTimer = setInterval(async () => {
    try {
      const latest = await loadConfig();
      runBatchScan(latest.domains.map((d) => d.domain));
    } catch {
      // Ignore transient config read error
    }
  }, intervalMs);
}

async function scanMissingDomains() {
  try {
    const config = await loadConfig();
    const missing = config.domains.map((d) => d.domain).filter((d) => !cache[d]);
    if (missing.length > 0 && !scanState.running) {
      runBatchScan(missing);
    }
  } catch {
    // Ignore
  }
}

async function serveStatic(reqPath, res) {
  const safePath = reqPath === '/' ? '/index.html' : reqPath;
  const resolved = path.resolve(PUBLIC_DIR, `.${safePath}`);
  if (!resolved.startsWith(PUBLIC_DIR)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  try {
    const content = await fs.readFile(resolved);
    const ext = path.extname(resolved);
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      'Cache-Control': 'no-cache',
    });
    res.end(content);
  } catch (err) {
    if (err.code === 'ENOENT') {
      res.writeHead(404);
      res.end('Not Found');
    } else {
      res.writeHead(500);
      res.end('Internal Server Error');
    }
  }
}

const server = http.createServer(async (req, res) => {
  const reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  const pathname = reqUrl.pathname;

  try {
    if (req.method === 'GET' && pathname === '/api/events') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        Connection: 'keep-alive',
      });
      res.write(`event: connected\ndata: ${JSON.stringify({ scanState })}\n\n`);
      sseClients.add(res);
      req.on('close', () => sseClients.delete(res));
      return;
    }

    if (req.method === 'GET' && pathname === '/api/dashboard') {
      const payload = await buildDashboardPayload();
      sendJson(res, 200, payload);
      return;
    }

    if (req.method === 'POST' && pathname === '/api/refresh') {
      const body = await readJsonBody(req);
      if (body.domain) {
        const result = await runSingleScan(body.domain);
        sendJson(res, 200, { ok: true, result });
      } else {
        const config = await loadConfig();
        const targets = config.domains.map((d) => d.domain);
        runBatchScan(targets);
        sendJson(res, 202, { ok: true, queued: targets.length });
      }
      return;
    }

    const whoisMatch = pathname.match(/^\/api\/domain\/([^/]+)\/whois$/);
    if (req.method === 'GET' && whoisMatch) {
      const domain = normalizeDomain(decodeURIComponent(whoisMatch[1]));
      if (!domain) {
        sendJson(res, 400, { error: '无效的域名' });
        return;
      }
      const raw = await queryWhoisRaw(domain);
      sendJson(res, 200, { domain, raw });
      return;
    }

    if (req.method === 'GET' && pathname === '/api/config') {
      const config = await loadConfig();
      sendJson(res, 200, config);
      return;
    }

    if (req.method === 'PUT' && pathname === '/api/config') {
      const body = await readJsonBody(req);
      const updated = await saveRawConfig(body.rawText);
      await resetAutoRefreshTimer();
      broadcastEvent('config_updated', { totalDomains: updated.domains.length });
      scanMissingDomains();
      sendJson(res, 200, { ok: true, config: updated });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/domains') {
      const body = await readJsonBody(req);
      const updated = await upsertDomainInConfig(body);
      const clean = normalizeDomain(body.domain);
      broadcastEvent('config_updated', { totalDomains: updated.domains.length });
      if (clean) {
        runSingleScan(clean).catch(() => {});
      }
      sendJson(res, 200, { ok: true, domain: clean, config: updated });
      return;
    }

    const deleteMatch = pathname.match(/^\/api\/domains\/([^/]+)$/);
    if (req.method === 'DELETE' && deleteMatch) {
      const domain = decodeURIComponent(deleteMatch[1]);
      const updated = await removeDomainFromConfig(domain);
      broadcastEvent('config_updated', { totalDomains: updated.domains.length });
      sendJson(res, 200, { ok: true, config: updated });
      return;
    }

    if (req.method === 'GET') {
      await serveStatic(pathname, res);
      return;
    }

    sendJson(res, 404, { error: 'Not Found' });
  } catch (err) {
    sendJson(res, 500, { error: err.message || 'Server error' });
  }
});

async function bootstrap() {
  cache = await loadCache();
  await loadConfig();
  await resetAutoRefreshTimer();

  // Watch domains.json for manual external edits
  let watchDebounce = null;
  try {
    fsSync.watch(CONFIG_PATH, () => {
      clearTimeout(watchDebounce);
      watchDebounce = setTimeout(async () => {
        try {
          const updated = await loadConfig();
          await resetAutoRefreshTimer();
          broadcastEvent('config_updated', { totalDomains: updated.domains.length });
          await scanMissingDomains();
        } catch {
          // Ignore partial writes while editing
        }
      }, 350);
    });
  } catch {
    // Ignore watch failure
  }

  server.listen(PORT, HOST, () => {
    console.log(`Domain Monitor running at http://${HOST}:${PORT}`);
    console.log(`Config file: ${CONFIG_PATH}`);
    scanMissingDomains();
  });
}

bootstrap();
