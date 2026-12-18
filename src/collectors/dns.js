const DNS_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'CAA', 'SOA', 'DS'];

async function dohQuery(name, type) {
  const endpoints = [
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`,
    `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`,
  ];

  for (const url of endpoints) {
    try {
      const res = await fetch(url, {
        signal: AbortSignal.timeout(6000),
        headers: { Accept: 'application/dns-json' },
      });
      if (!res.ok) continue;
      const json = await res.json();
      const answers = Array.isArray(json.Answer) ? json.Answer : [];
      return {
        ad: Boolean(json.AD),
        status: json.Status,
        records: answers.map((a) => ({
          name: String(a.name || '').replace(/\.+$/, ''),
          type: a.type,
          ttl: a.TTL,
          data: String(a.data || '').replace(/^"|"$/g, ''),
        })),
      };
    } catch {
      // Try next DoH endpoint
    }
  }

  return { ad: false, status: -1, records: [] };
}

function cleanTxtValue(data) {
  return String(data || '').replace(/"\s*"/g, '').replace(/^"|"$/g, '').trim();
}

/**
 * Collect DNS records and derive email / DNS security posture.
 */
export async function collectDns(domain) {
  const queries = [
    ...DNS_TYPES.map((type) => dohQuery(domain, type).then((res) => [type, res])),
    dohQuery(`_dmarc.${domain}`, 'TXT').then((res) => ['DMARC', res]),
  ];

  const entries = await Promise.all(queries);
  const records = {};
  let anyAdFlag = false;

  for (const [type, res] of entries) {
    if (res.ad) anyAdFlag = true;
    if (type === 'TXT' || type === 'DMARC') {
      records[type] = res.records.map((r) => ({ ...r, data: cleanTxtValue(r.data) }));
    } else if (type === 'NS' || type === 'CNAME') {
      records[type] = res.records.map((r) => ({ ...r, data: r.data.replace(/\.+$/, '') }));
    } else {
      records[type] = res.records;
    }
  }

  const txtValues = (records.TXT || []).map((r) => r.data);
  const spfRecord = txtValues.find((v) => /^v=spf1\b/i.test(v)) || '';

  const dmarcValues = (records.DMARC || []).map((r) => r.data);
  const dmarcRecord = dmarcValues.find((v) => /^v=DMARC1\b/i.test(v)) || '';
  const dmarcPolicyMatch = dmarcRecord.match(/\bp=(none|quarantine|reject)\b/i);
  const dmarcPolicy = dmarcPolicyMatch ? dmarcPolicyMatch[1].toLowerCase() : '';

  const security = {
    hasIPv6: (records.AAAA || []).length > 0,
    hasSPF: Boolean(spfRecord),
    spfRecord,
    hasDMARC: Boolean(dmarcRecord),
    dmarcPolicy,
    dmarcRecord,
    hasCAA: (records.CAA || []).length > 0,
    hasDNSSEC: anyAdFlag || (records.DS || []).length > 0,
  };

  return {
    records,
    security,
  };
}
