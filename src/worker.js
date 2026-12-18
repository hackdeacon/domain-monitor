import rawConfigJson from '../domains.json';
import { normalizeConfigObject, normalizeDomain } from './configShared.js';
import { scanDomain } from './scanner.js';
import { queryWhoisRaw } from './collectors/rdap.js';

const CACHE_ORIGIN = 'https://domain-monitor-cache.internal';

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

function cacheKeyRequest(domain) {
  return new Request(`${CACHE_ORIGIN}/scan/${encodeURIComponent(domain)}`);
}

async function getCachedScan(domain, env) {
  if (env?.DOMAIN_CACHE) {
    try {
      const kvVal = await env.DOMAIN_CACHE.get(`scan:${domain}`, 'json');
      if (kvVal) return kvVal;
    } catch {
      // Fall through to Cache API
    }
  }

  try {
    const cache = caches.default;
    const hit = await cache.match(cacheKeyRequest(domain));
    if (hit) {
      return await hit.json();
    }
  } catch {
    // Ignore Cache API errors in local/unusual envs
  }

  return null;
}

async function putCachedScan(domain, data, env, ttlMinutes = 60) {
  const payload = JSON.stringify(data);

  if (env?.DOMAIN_CACHE) {
    try {
      await env.DOMAIN_CACHE.put(`scan:${domain}`, payload, {
        expirationTtl: Math.max(3600, ttlMinutes * 60 * 2),
      });
    } catch {
      // Ignore KV write error
    }
  }

  try {
    const cache = caches.default;
    const maxAge = Math.max(300, ttlMinutes * 60);
    await cache.put(
      cacheKeyRequest(domain),
      new Response(payload, {
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': `public, max-age=${maxAge}`,
        },
      })
    );
  } catch {
    // Ignore Cache API error
  }
}

async function loadWorkerConfig(env) {
  let rawObj = rawConfigJson;
  let sourceLabel = 'domains.json (Bundled)';
  let readOnly = !env?.DOMAIN_CACHE;

  if (env?.DOMAIN_CACHE) {
    try {
      const override = await env.DOMAIN_CACHE.get('config:override', 'json');
      if (override && Array.isArray(override.domains)) {
        rawObj = override;
        sourceLabel = 'domains.json + Cloudflare KV';
      }
    } catch {
      // Use bundled config
    }
  }

  const normalized = normalizeConfigObject(rawObj);
  return {
    configPath: sourceLabel,
    runtime: 'cloudflare',
    readOnly,
    ...normalized,
    rawText: JSON.stringify(rawObj, null, 2),
  };
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const pathname = url.pathname;

    if (!pathname.startsWith('/api/')) {
      return env.ASSETS.fetch(request);
    }

    try {
      if (request.method === 'GET' && pathname === '/api/dashboard') {
        const config = await loadWorkerConfig(env);
        const cachedList = await Promise.all(
          config.domains.map(async (entry) => ({
            ...entry,
            data: await getCachedScan(entry.domain, env),
          }))
        );

        return jsonResponse({
          runtime: 'cloudflare',
          config: {
            configPath: config.configPath,
            runtime: 'cloudflare',
            readOnly: config.readOnly,
            refreshIntervalMinutes: config.refreshIntervalMinutes,
            alertThresholds: config.alertThresholds,
            rawText: config.rawText,
          },
          scanState: {
            running: false,
            completed: 0,
            total: 0,
            currentDomains: [],
            lastFullScanAt: null,
          },
          domains: cachedList,
        });
      }

      if (request.method === 'POST' && pathname === '/api/refresh') {
        const body = await request.json().catch(() => ({}));
        const config = await loadWorkerConfig(env);

        if (body.domain) {
          const clean = normalizeDomain(body.domain);
          if (!clean) {
            return jsonResponse({ error: '无效的域名' }, 400);
          }
          const result = await scanDomain(clean);
          ctx.waitUntil(putCachedScan(clean, result, env, config.refreshIntervalMinutes));
          return jsonResponse({ ok: true, result });
        }

        // Single-request fallback: scan first domain only so subrequest limits aren't exceeded;
        // the frontend orchestrates per-domain requests in Cloudflare mode.
        const first = config.domains[0]?.domain;
        if (first) {
          const result = await scanDomain(first);
          ctx.waitUntil(putCachedScan(first, result, env, config.refreshIntervalMinutes));
          return jsonResponse({ ok: true, result });
        }
        return jsonResponse({ ok: true });
      }

      const whoisMatch = pathname.match(/^\/api\/domain\/([^/]+)\/whois$/);
      if (request.method === 'GET' && whoisMatch) {
        const domain = normalizeDomain(decodeURIComponent(whoisMatch[1]));
        if (!domain) {
          return jsonResponse({ error: '无效的域名' }, 400);
        }
        const raw = await queryWhoisRaw(domain);
        return jsonResponse({ domain, raw });
      }

      if (request.method === 'GET' && pathname === '/api/config') {
        const config = await loadWorkerConfig(env);
        return jsonResponse(config);
      }

      if (request.method === 'PUT' && pathname === '/api/config') {
        if (!env?.DOMAIN_CACHE) {
          return jsonResponse(
            {
              error:
                '当前为无 KV 的 Cloudflare Workers 模式：domains.json 在构建时打包，请直接修改仓库中的 domains.json 并重新运行 wrangler deploy（或绑定 DOMAIN_CACHE KV 以支持在线编辑）。',
            },
            403
          );
        }
        const body = await request.json();
        const parsed = JSON.parse(body.rawText);
        if (!parsed || !Array.isArray(parsed.domains)) {
          return jsonResponse({ error: '配置文件必须包含 domains 数组' }, 400);
        }
        await env.DOMAIN_CACHE.put('config:override', JSON.stringify(parsed, null, 2));
        const config = await loadWorkerConfig(env);
        return jsonResponse({ ok: true, config });
      }

      if (request.method === 'POST' && pathname === '/api/domains') {
        if (!env?.DOMAIN_CACHE) {
          return jsonResponse(
            {
              error:
                '当前为无 KV 的 Cloudflare Workers 模式：请直接编辑 domains.json 并重新部署（或绑定 DOMAIN_CACHE KV）。',
            },
            403
          );
        }
        const body = await request.json();
        const clean = normalizeDomain(body.domain);
        if (!clean) {
          return jsonResponse({ error: '请输入有效的域名，例如 example.com' }, 400);
        }

        const current = await loadWorkerConfig(env);
        const parsed = JSON.parse(current.rawText);
        if (!Array.isArray(parsed.domains)) parsed.domains = [];

        const nextObj = {
          domain: clean,
          ...(body.name ? { name: String(body.name).trim() } : {}),
          ...(Array.isArray(body.tags) && body.tags.length > 0
            ? { tags: body.tags.map((t) => String(t).trim()).filter(Boolean) }
            : {}),
          ...(body.notes ? { notes: String(body.notes).trim() } : {}),
        };
        const hasMetadata = nextObj.name || nextObj.tags || nextObj.notes;
        const val = hasMetadata ? nextObj : clean;

        const idx = parsed.domains.findIndex((item) => {
          const d = typeof item === 'string' ? normalizeDomain(item) : normalizeDomain(item?.domain);
          return d === clean;
        });
        if (idx >= 0) parsed.domains[idx] = val;
        else parsed.domains.push(val);

        await env.DOMAIN_CACHE.put('config:override', JSON.stringify(parsed, null, 2));
        const config = await loadWorkerConfig(env);
        return jsonResponse({ ok: true, domain: clean, config });
      }

      const deleteMatch = pathname.match(/^\/api\/domains\/([^/]+)$/);
      if (request.method === 'DELETE' && deleteMatch) {
        if (!env?.DOMAIN_CACHE) {
          return jsonResponse(
            {
              error:
                '当前为无 KV 的 Cloudflare Workers 模式：请直接编辑 domains.json 并重新部署（或绑定 DOMAIN_CACHE KV）。',
            },
            403
          );
        }
        const clean = normalizeDomain(decodeURIComponent(deleteMatch[1]));
        const current = await loadWorkerConfig(env);
        const parsed = JSON.parse(current.rawText);
        parsed.domains = (parsed.domains || []).filter((item) => {
          const d = typeof item === 'string' ? normalizeDomain(item) : normalizeDomain(item?.domain);
          return d !== clean;
        });
        await env.DOMAIN_CACHE.put('config:override', JSON.stringify(parsed, null, 2));
        const config = await loadWorkerConfig(env);
        return jsonResponse({ ok: true, config });
      }

      return jsonResponse({ error: 'Not Found' }, 404);
    } catch (err) {
      return jsonResponse({ error: err.message || 'Worker error' }, 500);
    }
  },

  async scheduled(_event, env, ctx) {
    const config = await loadWorkerConfig(env);
    // Refresh up to 2 oldest/uncached domains per cron invocation to stay well within Free Plan limits
    const items = await Promise.all(
      config.domains.map(async (d) => ({
        domain: d.domain,
        cached: await getCachedScan(d.domain, env),
      }))
    );

    items.sort((a, b) => {
      const ta = a.cached?.lastCheckedAt ? Date.parse(a.cached.lastCheckedAt) : 0;
      const tb = b.cached?.lastCheckedAt ? Date.parse(b.cached.lastCheckedAt) : 0;
      return ta - tb;
    });

    const batch = items.slice(0, 2);
    ctx.waitUntil(
      Promise.all(
        batch.map(async ({ domain }) => {
          const result = await scanDomain(domain);
          await putCachedScan(domain, result, env, config.refreshIntervalMinutes);
        })
      )
    );
  },
};
