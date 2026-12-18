import { collectRegistration } from './collectors/rdap.js';
import { collectSsl } from './collectors/ssl.js';
import { collectCtSubdomains } from './collectors/ct.js';
import { collectDns } from './collectors/dns.js';
import { collectHttp, collectIpIntel, collectWayback } from './collectors/httpAndIp.js';

function computeHealthSummary(registration, ssl, dns, http) {
  let score = 0;
  const maxScore = 100;
  const checks = [];

  // 1. Domain registration validity (20 pts)
  const domainDays = registration?.daysRemaining;
  if (typeof domainDays === 'number' && domainDays > 30) {
    score += 20;
    checks.push({ key: 'domainExpiry', label: '域名有效期充足', ok: true });
  } else if (typeof domainDays === 'number' && domainDays > 0) {
    score += 10;
    checks.push({ key: 'domainExpiry', label: `域名将在 ${domainDays} 天后到期`, ok: false });
  } else {
    checks.push({ key: 'domainExpiry', label: '域名到期信息缺失或已过期', ok: false });
  }

  // 2. SSL valid & > 14 days (20 pts)
  if (ssl?.available && ssl?.authorized && (ssl?.daysRemaining ?? 0) > 14) {
    score += 20;
    checks.push({ key: 'ssl', label: 'SSL 证书有效', ok: true });
  } else if (ssl?.available && (ssl?.daysRemaining ?? 0) > 0) {
    score += 10;
    checks.push({ key: 'ssl', label: ssl.authorized ? 'SSL 即将到期' : `SSL 校验警告: ${ssl.authorizationError}`, ok: false });
  } else {
    checks.push({ key: 'ssl', label: 'SSL 不可用或已过期', ok: false });
  }

  // 3. HTTPS Reachable & HTTP->HTTPS Redirect (15 pts)
  if (http?.reachable && http.statusCode >= 200 && http.statusCode < 400) {
    score += 10;
    checks.push({ key: 'http', label: `HTTPS 正常 (${http.statusCode})`, ok: true });
  } else {
    checks.push({ key: 'http', label: 'HTTPS 访问异常', ok: false });
  }
  if (http?.httpRedirect?.redirectsToHttps) {
    score += 5;
    checks.push({ key: 'httpsRedirect', label: 'HTTP 自动跳转 HTTPS', ok: true });
  } else {
    checks.push({ key: 'httpsRedirect', label: '未强制 HTTP 跳转 HTTPS', ok: false });
  }

  // 4. HSTS (10 pts)
  if (http?.securityHeaders?.hsts) {
    score += 10;
    checks.push({ key: 'hsts', label: '已启用 HSTS', ok: true });
  } else {
    checks.push({ key: 'hsts', label: '未检测到 HSTS 头', ok: false });
  }

  // 5. DNSSEC (10 pts)
  if (registration?.dnssecSigned || dns?.security?.hasDNSSEC) {
    score += 10;
    checks.push({ key: 'dnssec', label: '已启用 DNSSEC', ok: true });
  } else {
    checks.push({ key: 'dnssec', label: '未启用 DNSSEC', ok: false });
  }

  // 6. SPF & DMARC (15 pts)
  if (dns?.security?.hasSPF) {
    score += 7;
    checks.push({ key: 'spf', label: '已配置 SPF 记录', ok: true });
  } else {
    checks.push({ key: 'spf', label: '缺少 SPF 记录', ok: false });
  }

  if (dns?.security?.hasDMARC) {
    score += 8;
    checks.push({ key: 'dmarc', label: `已配置 DMARC (${dns.security.dmarcPolicy || '已启用'})`, ok: true });
  } else {
    checks.push({ key: 'dmarc', label: '缺少 DMARC 记录', ok: false });
  }

  // 7. CAA (5 pts) & IPv6 (5 pts)
  if (dns?.security?.hasCAA) {
    score += 5;
    checks.push({ key: 'caa', label: '已配置 CAA 记录', ok: true });
  } else {
    checks.push({ key: 'caa', label: '未配置 CAA 记录', ok: false });
  }

  if (dns?.security?.hasIPv6) {
    score += 5;
    checks.push({ key: 'ipv6', label: '支持 IPv6 (AAAA)', ok: true });
  } else {
    checks.push({ key: 'ipv6', label: '未配置 IPv6', ok: false });
  }

  return {
    score: Math.min(maxScore, score),
    checks,
  };
}

/**
 * Scan all public intelligence sources for a single domain.
 */
export async function scanDomain(domain) {
  const startedAt = Date.now();

  const [regRes, sslRes, ctRes, dnsRes, httpRes, waybackRes] = await Promise.allSettled([
    collectRegistration(domain),
    collectSsl(domain),
    collectCtSubdomains(domain),
    collectDns(domain),
    collectHttp(domain),
    collectWayback(domain),
  ]);

  const registration =
    regRes.status === 'fulfilled'
      ? regRes.value
      : { source: 'NONE', error: regRes.reason?.message || '未知错误' };

  const ssl =
    sslRes.status === 'fulfilled'
      ? sslRes.value
      : { available: false, error: sslRes.reason?.message || '未知错误' };

  const ct =
    ctRes.status === 'fulfilled'
      ? ctRes.value
      : { source: 'NONE', error: ctRes.reason?.message || '未知错误', subdomains: [], recentCertificates: [], totalSubdomainsCount: 0 };

  const dns =
    dnsRes.status === 'fulfilled'
      ? dnsRes.value
      : { records: {}, security: {} };

  const http =
    httpRes.status === 'fulfilled'
      ? httpRes.value
      : { reachable: false, error: httpRes.reason?.message || '未知错误' };

  const wayback =
    waybackRes.status === 'fulfilled'
      ? waybackRes.value
      : { available: false };

  const primaryIp =
    dns.records?.A?.[0]?.data ||
    dns.records?.AAAA?.[0]?.data ||
    '';

  const ipIntel = await collectIpIntel(primaryIp);
  const health = computeHealthSummary(registration, ssl, dns, http);

  return {
    domain,
    lastCheckedAt: new Date().toISOString(),
    scanDurationMs: Date.now() - startedAt,
    registration,
    ssl,
    ct,
    dns,
    http,
    ipIntel,
    wayback,
    health,
  };
}

/**
 * Scan multiple domains with bounded concurrency.
 */
export async function scanDomainsWithConcurrency(domains, concurrency = 3, onProgress) {
  const results = new Map();
  let index = 0;

  async function worker() {
    while (index < domains.length) {
      const currentIdx = index++;
      const domain = domains[currentIdx];
      try {
        const result = await scanDomain(domain);
        results.set(domain, result);
        if (onProgress) onProgress({ completed: results.size, total: domains.length, domain, result });
      } catch (err) {
        if (onProgress) onProgress({ completed: results.size, total: domains.length, domain, error: err.message });
      }
    }
  }

  const workerCount = Math.min(concurrency, Math.max(1, domains.length));
  await Promise.all(Array.from({ length: workerCount }, () => worker()));
  return results;
}
