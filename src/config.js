import fs from 'node:fs/promises';
import path from 'node:path';
import { DEFAULT_CONFIG, normalizeConfigObject, normalizeDomain } from './configShared.js';

export { normalizeDomain };
export const CONFIG_PATH = path.resolve(process.cwd(), 'domains.json');

/**
 * Load and normalize domains.json.
 */
export async function loadConfig() {
  try {
    const raw = await fs.readFile(CONFIG_PATH, 'utf8');
    const parsed = JSON.parse(raw);
    const normalized = normalizeConfigObject(parsed);

    return {
      configPath: CONFIG_PATH,
      ...normalized,
      rawText: raw,
    };
  } catch (err) {
    if (err.code === 'ENOENT') {
      await fs.writeFile(CONFIG_PATH, JSON.stringify(DEFAULT_CONFIG, null, 2) + '\n', 'utf8');
      return {
        configPath: CONFIG_PATH,
        ...DEFAULT_CONFIG,
        rawText: JSON.stringify(DEFAULT_CONFIG, null, 2),
      };
    }
    throw new Error(`无法读取或解析 domains.json: ${err.message}`);
  }
}

/**
 * Save raw JSON config back to domains.json after validation.
 */
export async function saveRawConfig(rawText) {
  const parsed = JSON.parse(rawText);
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.domains)) {
    throw new Error('配置文件必须包含 domains 数组');
  }
  const formatted = JSON.stringify(parsed, null, 2) + '\n';
  await fs.writeFile(CONFIG_PATH, formatted, 'utf8');
  return loadConfig();
}

/**
 * Add or update a single domain entry in domains.json.
 */
export async function upsertDomainInConfig(entry) {
  const domain = normalizeDomain(entry.domain);
  if (!domain) {
    throw new Error('请输入有效的域名，例如 example.com');
  }
  const raw = await fs.readFile(CONFIG_PATH, 'utf8');
  const parsed = JSON.parse(raw);
  if (!Array.isArray(parsed.domains)) parsed.domains = [];

  const nextObj = {
    domain,
    ...(entry.name ? { name: String(entry.name).trim() } : {}),
    ...(Array.isArray(entry.tags) && entry.tags.length > 0
      ? { tags: entry.tags.map((t) => String(t).trim()).filter(Boolean) }
      : {}),
    ...(entry.notes ? { notes: String(entry.notes).trim() } : {}),
  };

  const hasMetadata = nextObj.name || nextObj.tags || nextObj.notes;
  const idx = parsed.domains.findIndex((item) => {
    const d = typeof item === 'string' ? normalizeDomain(item) : normalizeDomain(item?.domain);
    return d === domain;
  });

  const valueToStore = hasMetadata ? nextObj : domain;
  if (idx >= 0) {
    parsed.domains[idx] = valueToStore;
  } else {
    parsed.domains.push(valueToStore);
  }

  await fs.writeFile(CONFIG_PATH, JSON.stringify(parsed, null, 2) + '\n', 'utf8');
  return loadConfig();
}

/**
 * Remove a domain from domains.json.
 */
export async function removeDomainFromConfig(targetDomain) {
  const domain = normalizeDomain(targetDomain);
  const raw = await fs.readFile(CONFIG_PATH, 'utf8');
  const parsed = JSON.parse(raw);
  if (!Array.isArray(parsed.domains)) parsed.domains = [];

  parsed.domains = parsed.domains.filter((item) => {
    const d = typeof item === 'string' ? normalizeDomain(item) : normalizeDomain(item?.domain);
    return d !== domain;
  });

  await fs.writeFile(CONFIG_PATH, JSON.stringify(parsed, null, 2) + '\n', 'utf8');
  return loadConfig();
}
