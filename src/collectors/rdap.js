let ianaBootstrapCache = {
  fetchedAt: 0,
  tldMap: new Map(),
};

const IANA_BOOTSTRAP_TTL_MS = 24 * 60 * 60 * 1000;

function isWorkersRuntime() {
  return typeof WebSocketPair !== 'undefined';
}

/**
 * Load IANA RDAP DNS bootstrap mapping (TLD -> RDAP base URL).
 */
async function getRdapBaseUrl(domain) {
  const parts = domain.split('.');
  const tld = parts[parts.length - 1];

  const now = Date.now();
  if (now - ianaBootstrapCache.fetchedAt > IANA_BOOTSTRAP_TTL_MS || ianaBootstrapCache.tldMap.size === 0) {
    try {
      const res = await fetch('https://data.iana.org/rdap/dns.json', {
        signal: AbortSignal.timeout(8000),
        headers: { Accept: 'application/json' },
      });
      if (res.ok) {
        const json = await res.json();
        const nextMap = new Map();
        for (const service of json.services || []) {
          const [tlds, urls] = service;
          if (Array.isArray(tlds) && Array.isArray(urls) && urls.length > 0) {
            const base = urls.find((u) => u.startsWith('https://')) || urls[0];
            for (const t of tlds) {
              nextMap.set(String(t).toLowerCase(), base.endsWith('/') ? base : `${base}/`);
            }
          }
        }
        ianaBootstrapCache = { fetchedAt: now, tldMap: nextMap };
      }
    } catch {
      // Fall back to rdap.org if IANA bootstrap fails
    }
  }

  return ianaBootstrapCache.tldMap.get(tld) || 'https://rdap.org/';
}

function extractVcardField(vcardArray, fieldName) {
  if (!Array.isArray(vcardArray) || vcardArray.length < 2) return '';
  const props = vcardArray[1];
  if (!Array.isArray(props)) return '';
  for (const prop of props) {
    if (Array.isArray(prop) && prop[0] === fieldName && prop[3]) {
      return Array.isArray(prop[3]) ? prop[3].filter(Boolean).join(' ') : String(prop[3]);
    }
  }
  return '';
}

function findEntityByRole(entities, roleName) {
  if (!Array.isArray(entities)) return null;
  for (const ent of entities) {
    if (Array.isArray(ent.roles) && ent.roles.includes(roleName)) {
      return ent;
    }
    if (Array.isArray(ent.entities)) {
      const nested = findEntityByRole(ent.entities, roleName);
      if (nested) return nested;
    }
  }
  return null;
}

function calcDaysRemaining(isoDate) {
  if (!isoDate) return null;
  const ts = Date.parse(isoDate);
  if (Number.isNaN(ts)) return null;
  return Math.ceil((ts - Date.now()) / (1000 * 60 * 60 * 24));
}

function parseRdapPayload(data, sourceUrl) {
  const events = Array.isArray(data.events) ? data.events : [];
  const getEvent = (action) => events.find((e) => e.eventAction === action)?.eventDate || null;

  const createdAt = getEvent('registration');
  const expiresAt = getEvent('expiration');
  const updatedAt = getEvent('last changed') || getEvent('last update of RDAP database');

  const registrarEntity = findEntityByRole(data.entities, 'registrar');
  const registrar =
    extractVcardField(registrarEntity?.vcardArray, 'fn') ||
    extractVcardField(registrarEntity?.vcardArray, 'org') ||
    registrarEntity?.handle ||
    '';

  const abuseEntity = findEntityByRole(data.entities, 'abuse');
  const abuseEmail = extractVcardField(abuseEntity?.vcardArray, 'email');
  const abusePhone = extractVcardField(abuseEntity?.vcardArray, 'tel');

  const registrantEntity = findEntityByRole(data.entities, 'registrant');
  const registrantOrg =
    extractVcardField(registrantEntity?.vcardArray, 'org') ||
    extractVcardField(registrantEntity?.vcardArray, 'fn') ||
    '';

  const nameservers = Array.isArray(data.nameservers)
    ? data.nameservers.map((ns) => String(ns.ldhName || ns.unicodeName || '').toLowerCase()).filter(Boolean)
    : [];

  const statuses = Array.isArray(data.status) ? data.status.map(String) : [];
  const dnssecSigned = Boolean(data.secureDNS?.delegationSigned);

  return {
    source: 'RDAP',
    sourceUrl,
    domain: data.ldhName || data.unicodeName || '',
    registrar,
    registrantOrg,
    abuseContact: [abuseEmail, abusePhone].filter(Boolean).join(' / '),
    createdAt,
    updatedAt,
    expiresAt,
    daysRemaining: calcDaysRemaining(expiresAt),
    statuses,
    nameservers: [...new Set(nameservers)],
    dnssecSigned,
    rawRdap: data,
  };
}

async function tcpWhoisSingle(server, query) {
  const { connect } = await import('cloudflare:sockets');
  const socket = connect({ hostname: server, port: 43 });

  const timeoutPromise = new Promise((_, reject) =>
    setTimeout(() => {
      try {
        socket.close();
      } catch {
        // ignore
      }
      reject(new Error(`WHOIS 连接超时 (${server})`));
    }, 7500)
  );

  const readPromise = (async () => {
    const writer = socket.writable.getWriter();
    await writer.write(new TextEncoder().encode(`${query}\r\n`));
    writer.releaseLock();

    const reader = socket.readable.getReader();
    const decoder = new TextDecoder();
    let result = '';
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      result += decoder.decode(value, { stream: true });
      if (result.length > 512 * 1024) break;
    }
    result += decoder.decode();
    try {
      socket.close();
    } catch {
      // ignore
    }
    return result;
  })();

  return Promise.race([readPromise, timeoutPromise]);
}

async function queryWhoisViaSockets(domain) {
  const ianaResp = await tcpWhoisSingle('whois.iana.org', domain);
  const referMatch = ianaResp.match(/^refer:\s*([^\s\r\n]+)/im);
  if (!referMatch) {
    return ianaResp;
  }
  const referServer = referMatch[1].trim();
  if (!referServer) return ianaResp;

  const query = referServer.includes('verisign-grs.com') ? `domain ${domain}` : domain;
  return tcpWhoisSingle(referServer, query);
}

/**
 * Execute raw WHOIS lookup: uses cloudflare:sockets in Workers, or /usr/bin/whois in Node.js.
 */
export async function queryWhoisRaw(domain) {
  if (isWorkersRuntime()) {
    return queryWhoisViaSockets(domain);
  }

  const { execFile } = await import('node:child_process');
  const { promisify } = await import('node:util');
  const execFileAsync = promisify(execFile);
  const { stdout } = await execFileAsync('/usr/bin/whois', [domain], {
    timeout: 9000,
    maxBuffer: 1024 * 1024,
  });
  return stdout;
}

function parseDateSafe(str) {
  if (!str) return null;
  const cleaned = str.trim().replace(/\s*\(.*?\)\s*$/, '');
  const ts = Date.parse(cleaned);
  if (!Number.isNaN(ts)) return new Date(ts).toISOString();
  const m = cleaned.match(/^(\d{4}-\d{2}-\d{2})(?:[T ](\d{2}:\d{2}:\d{2}))?/);
  if (m) {
    const iso = `${m[1]}T${m[2] || '00:00:00'}Z`;
    if (!Number.isNaN(Date.parse(iso))) return iso;
  }
  return null;
}

function parseWhoisText(rawText, domain) {
  // Ignore IANA TLD referral preamble when macOS `whois` includes `# whois.<registry>` sections
  const sectionMarkers = [...rawText.matchAll(/^#\s+[a-z0-9.-]+/gim)];
  const relevantText =
    sectionMarkers.length > 0 ? rawText.slice(sectionMarkers[sectionMarkers.length - 1].index) : rawText;

  const lines = relevantText.split(/\r?\n/);
  let registrar = '';
  let registrantOrg = '';
  let createdAt = null;
  let expiresAt = null;
  let updatedAt = null;
  let dnssecSigned = false;
  const nameservers = new Set();
  const statuses = new Set();

  for (const line of lines) {
    const idx = line.indexOf(':');
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim().toLowerCase();
    const val = line.slice(idx + 1).trim();
    if (!val) continue;

    if (!registrar && (key === 'registrar' || key === 'sponsoring registrar')) {
      registrar = val;
    } else if (!registrantOrg && (key === 'registrant' || key === 'registrant organization')) {
      registrantOrg = val;
    } else if (!createdAt && (key === 'creation date' || key === 'created on' || key === 'registration time' || key === 'registered on')) {
      createdAt = parseDateSafe(val);
    } else if (
      !expiresAt &&
      (key === 'registry expiry date' ||
        key === 'registrar registration expiration date' ||
        key === 'expiration date' ||
        key === 'expiration time' ||
        key === 'expiry date' ||
        key === 'paid-till')
    ) {
      expiresAt = parseDateSafe(val);
    } else if (!updatedAt && (key === 'updated date' || key === 'last updated on' || key === 'last-update')) {
      updatedAt = parseDateSafe(val);
    } else if (key === 'name server' || key === 'nserver') {
      const ns = val.split(/\s+/)[0].toLowerCase().replace(/\.+$/, '');
      if (ns) nameservers.add(ns);
    } else if (key === 'domain status' || key === 'status') {
      const st = val.split(/\s+/)[0];
      if (st) statuses.add(st);
    } else if (key === 'dnssec') {
      if (val.toLowerCase().includes('signed') && !val.toLowerCase().includes('unsigned')) {
        dnssecSigned = true;
      }
    }
  }

  return {
    source: 'WHOIS',
    sourceUrl: `whois://${domain}`,
    domain,
    registrar,
    registrantOrg,
    abuseContact: '',
    createdAt,
    updatedAt,
    expiresAt,
    daysRemaining: calcDaysRemaining(expiresAt),
    statuses: [...statuses],
    nameservers: [...nameservers],
    dnssecSigned,
    whoisRaw: rawText,
  };
}

/**
 * Collect domain registration information via RDAP first, then WHOIS fallback.
 */
export async function collectRegistration(domain) {
  const baseUrl = await getRdapBaseUrl(domain);
  const candidates = [`${baseUrl}domain/${encodeURIComponent(domain)}`];
  if (!baseUrl.includes('rdap.org')) {
    candidates.push(`https://rdap.org/domain/${encodeURIComponent(domain)}`);
  }

  let lastError = null;
  for (const url of candidates) {
    try {
      const res = await fetch(url, {
        signal: AbortSignal.timeout(9000),
        headers: { Accept: 'application/rdap+json, application/json' },
      });
      if (res.ok) {
        const data = await res.json();
        return parseRdapPayload(data, url);
      }
      lastError = new Error(`RDAP HTTP ${res.status}`);
    } catch (err) {
      lastError = err;
    }
  }

  try {
    const rawText = await queryWhoisRaw(domain);
    if (rawText && rawText.trim().length > 0) {
      return parseWhoisText(rawText, domain);
    }
  } catch (err) {
    lastError = err;
  }

  return {
    source: 'NONE',
    error: lastError ? lastError.message : 'RDAP/WHOIS 查询失败',
    domain,
    registrar: '',
    createdAt: null,
    updatedAt: null,
    expiresAt: null,
    daysRemaining: null,
    statuses: [],
    nameservers: [],
    dnssecSigned: false,
  };
}
