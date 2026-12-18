export const DEFAULT_CONFIG = {
  refreshIntervalMinutes: 60,
  alertThresholds: {
    domainExpiryDays: 30,
    sslExpiryDays: 14,
  },
  domains: [],
};

/**
 * Normalize a user-provided domain string (strips protocol, path, port, whitespace).
 */
export function normalizeDomain(input) {
  if (typeof input !== 'string') return '';
  let d = input.trim().toLowerCase();
  if (!d) return '';
  d = d.replace(/^https?:\/\//, '');
  d = d.split('/')[0];
  d = d.split('?')[0];
  d = d.split('#')[0];
  d = d.split(':')[0];
  d = d.replace(/\.+$/, '');
  if (!/^[a-z0-9.-]+\.[a-z0-9-]{2,}$/i.test(d)) {
    return '';
  }
  return d;
}

/**
 * Parse and normalize a parsed config object.
 */
export function normalizeConfigObject(parsed) {
  const refreshIntervalMinutes = Number.isFinite(Number(parsed?.refreshIntervalMinutes))
    ? Math.max(1, Number(parsed.refreshIntervalMinutes))
    : DEFAULT_CONFIG.refreshIntervalMinutes;

  const alertThresholds = {
    domainExpiryDays: Number.isFinite(Number(parsed?.alertThresholds?.domainExpiryDays))
      ? Number(parsed.alertThresholds.domainExpiryDays)
      : DEFAULT_CONFIG.alertThresholds.domainExpiryDays,
    sslExpiryDays: Number.isFinite(Number(parsed?.alertThresholds?.sslExpiryDays))
      ? Number(parsed.alertThresholds.sslExpiryDays)
      : DEFAULT_CONFIG.alertThresholds.sslExpiryDays,
  };

  const seen = new Set();
  const domains = [];
  const rawList = Array.isArray(parsed?.domains) ? parsed.domains : [];

  for (const item of rawList) {
    if (typeof item === 'string') {
      const domain = normalizeDomain(item);
      if (domain && !seen.has(domain)) {
        seen.add(domain);
        domains.push({ domain, name: '', tags: [], notes: '' });
      }
    } else if (item && typeof item === 'object') {
      const domain = normalizeDomain(item.domain || item.host || '');
      if (domain && !seen.has(domain)) {
        seen.add(domain);
        domains.push({
          domain,
          name: typeof item.name === 'string' ? item.name.trim() : '',
          tags: Array.isArray(item.tags)
            ? item.tags.map((t) => String(t).trim()).filter(Boolean)
            : [],
          notes: typeof item.notes === 'string' ? item.notes.trim() : '',
        });
      }
    }
  }

  return {
    refreshIntervalMinutes,
    alertThresholds,
    domains,
  };
}
