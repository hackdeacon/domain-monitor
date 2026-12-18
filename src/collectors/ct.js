const MAX_STORED_SUBDOMAINS = 500;
const MAX_RECENT_CERTS = 25;

// Serialize crt.sh requests to avoid concurrent 502/429 bursts
let crtShQueue = Promise.resolve();

function enqueueCrtSh(fn) {
  const run = crtShQueue.then(fn, fn);
  crtShQueue = run.then(
    () => new Promise((r) => setTimeout(r, 400)),
    () => new Promise((r) => setTimeout(r, 400))
  );
  return run;
}

function cleanSubdomainList(rawNames, rootDomain) {
  const suffix = `.${rootDomain}`;
  const set = new Set();

  for (const raw of rawNames) {
    if (!raw) continue;
    for (const line of String(raw).split(/\r?\n/)) {
      const name = line.trim().toLowerCase().replace(/\.+$/, '');
      if (!name) continue;
      if (name === rootDomain || name.endsWith(suffix) || name === `*.${rootDomain}`) {
        set.add(name);
      }
    }
  }

  return [...set].sort((a, b) => {
    const aWild = a.startsWith('*.') ? 1 : 0;
    const bWild = b.startsWith('*.') ? 1 : 0;
    if (aWild !== bWild) return aWild - bWild;
    return a.localeCompare(b);
  });
}

async function queryCrtShOnce(domain) {
  const url = `https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`;
  const res = await fetch(url, {
    signal: AbortSignal.timeout(16000),
    headers: {
      Accept: 'application/json',
      'User-Agent': 'DomainMonitor/1.0',
    },
  });

  if (!res.ok) {
    throw new Error(`crt.sh HTTP ${res.status}`);
  }

  const rows = await res.json();
  if (!Array.isArray(rows)) {
    throw new Error('crt.sh 返回格式异常');
  }

  const rawNames = [];
  const seenCertIds = new Set();
  const recentCerts = [];

  const sorted = [...rows].sort((a, b) => {
    const ta = Date.parse(a.entry_timestamp || a.not_before || 0) || 0;
    const tb = Date.parse(b.entry_timestamp || b.not_before || 0) || 0;
    return tb - ta;
  });

  for (const row of sorted) {
    if (row.name_value) rawNames.push(row.name_value);
    if (row.common_name) rawNames.push(row.common_name);

    const certKey = row.id || `${row.serial_number}-${row.not_before}`;
    if (recentCerts.length < MAX_RECENT_CERTS && !seenCertIds.has(certKey)) {
      seenCertIds.add(certKey);
      recentCerts.push({
        id: row.id || null,
        commonName: row.common_name || '',
        issuerName: row.issuer_name || '',
        notBefore: row.not_before || null,
        notAfter: row.not_after || null,
        entryTimestamp: row.entry_timestamp || null,
        url: row.id ? `https://crt.sh/?id=${row.id}` : null,
      });
    }
  }

  const subdomains = cleanSubdomainList(rawNames, domain);
  return {
    source: 'crt.sh',
    queryUrl: `https://crt.sh/?q=%25.${encodeURIComponent(domain)}`,
    totalCertificatesSeen: rows.length,
    totalSubdomainsCount: subdomains.length,
    subdomains: subdomains.slice(0, MAX_STORED_SUBDOMAINS),
    truncated: subdomains.length > MAX_STORED_SUBDOMAINS,
    recentCertificates: recentCerts,
  };
}

async function queryCrtSh(domain) {
  return enqueueCrtSh(async () => {
    try {
      return await queryCrtShOnce(domain);
    } catch (firstErr) {
      if (firstErr.message.includes('502') || firstErr.message.includes('503') || firstErr.message.includes('429')) {
        await new Promise((r) => setTimeout(r, 1000));
        return await queryCrtShOnce(domain);
      }
      throw firstErr;
    }
  });
}

async function queryCertSpotter(domain) {
  const url = `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(
    domain
  )}&include_subdomains=true&expand=dns_names&expand=issuer`;
  const res = await fetch(url, {
    signal: AbortSignal.timeout(12000),
    headers: { Accept: 'application/json' },
  });

  if (!res.ok) {
    throw new Error(`CertSpotter HTTP ${res.status}`);
  }

  const rows = await res.json();
  if (!Array.isArray(rows)) {
    throw new Error('CertSpotter 返回格式异常');
  }

  const rawNames = [];
  const recentCerts = [];

  const sorted = [...rows].sort((a, b) => {
    const ta = Date.parse(a.not_before || 0) || 0;
    const tb = Date.parse(b.not_before || 0) || 0;
    return tb - ta;
  });

  for (const row of sorted) {
    if (Array.isArray(row.dns_names)) {
      rawNames.push(...row.dns_names);
    }
    if (recentCerts.length < MAX_RECENT_CERTS) {
      recentCerts.push({
        id: row.id || null,
        commonName: Array.isArray(row.dns_names) ? row.dns_names[0] || '' : '',
        issuerName: row.issuer?.name || row.issuer?.friendly_name || '',
        notBefore: row.not_before || null,
        notAfter: row.not_after || null,
        entryTimestamp: row.not_before || null,
        url: `https://crt.sh/?q=%25.${encodeURIComponent(domain)}`,
      });
    }
  }

  const subdomains = cleanSubdomainList(rawNames, domain);
  return {
    source: 'CertSpotter',
    queryUrl: `https://crt.sh/?q=%25.${encodeURIComponent(domain)}`,
    totalCertificatesSeen: rows.length,
    totalSubdomainsCount: subdomains.length,
    subdomains: subdomains.slice(0, MAX_STORED_SUBDOMAINS),
    truncated: subdomains.length > MAX_STORED_SUBDOMAINS,
    recentCertificates: recentCerts,
  };
}

async function queryHackerTarget(domain) {
  const url = `https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(domain)}`;
  const res = await fetch(url, {
    signal: AbortSignal.timeout(10000),
    headers: { 'User-Agent': 'DomainMonitor/1.0' },
  });

  if (!res.ok) {
    throw new Error(`HackerTarget HTTP ${res.status}`);
  }

  const text = await res.text();
  if (!text || text.startsWith('error ') || text.includes('API count exceeded')) {
    throw new Error(text.trim() || 'HackerTarget 无结果');
  }

  const rawNames = text
    .split(/\r?\n/)
    .map((line) => line.split(',')[0]?.trim())
    .filter(Boolean);

  const subdomains = cleanSubdomainList(rawNames, domain);
  return {
    source: 'HackerTarget',
    queryUrl: `https://crt.sh/?q=%25.${encodeURIComponent(domain)}`,
    totalCertificatesSeen: 0,
    totalSubdomainsCount: subdomains.length,
    subdomains: subdomains.slice(0, MAX_STORED_SUBDOMAINS),
    truncated: subdomains.length > MAX_STORED_SUBDOMAINS,
    recentCertificates: [],
  };
}

/**
 * Query Certificate Transparency logs (crt.sh primary, CertSpotter & HackerTarget fallbacks).
 */
export async function collectCtSubdomains(domain) {
  const errors = [];

  try {
    return await queryCrtSh(domain);
  } catch (err) {
    errors.push(`crt.sh: ${err.message}`);
  }

  try {
    const cs = await queryCertSpotter(domain);
    cs.primaryWarning = errors.join('; ');
    return cs;
  } catch (err) {
    errors.push(`CertSpotter: ${err.message}`);
  }

  try {
    const ht = await queryHackerTarget(domain);
    ht.primaryWarning = errors.join('; ');
    return ht;
  } catch (err) {
    errors.push(`HackerTarget: ${err.message}`);
  }

  return {
    source: 'NONE',
    queryUrl: `https://crt.sh/?q=%25.${encodeURIComponent(domain)}`,
    error: errors.join('; '),
    totalCertificatesSeen: 0,
    totalSubdomainsCount: 0,
    subdomains: [],
    truncated: false,
    recentCertificates: [],
  };
}
