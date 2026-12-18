function extractTitle(html) {
  if (!html) return '';
  const match = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  if (!match) return '';
  return match[1].replace(/\s+/g, ' ').trim().slice(0, 120);
}

async function probeHttps(domain) {
  const start = performance.now();
  const redirectChain = [];
  let currentUrl = `https://${domain}/`;
  let finalRes = null;

  try {
    for (let hop = 0; hop < 6; hop++) {
      let res;
      try {
        res = await fetch(currentUrl, {
          method: 'GET',
          redirect: 'manual',
          signal: AbortSignal.timeout(8000),
          headers: {
            'User-Agent': 'Mozilla/5.0 (compatible; DomainMonitor/1.0)',
            Accept: 'text/html,application/xhtml+xml,*/*',
          },
        });
      } catch {
        // Fallback to standard follow fetch (e.g. Cloudflare Workers edge restrictions on manual redirect)
        res = await fetch(currentUrl, {
          method: 'GET',
          redirect: 'follow',
          signal: AbortSignal.timeout(8000),
        });
        currentUrl = res.url || currentUrl;
        redirectChain.push({ url: currentUrl, status: res.status });
        finalRes = res;
        break;
      }

      redirectChain.push({ url: currentUrl, status: res.status });
      if (res.status >= 300 && res.status < 400) {
        const loc = res.headers.get('location');
        if (!loc) {
          finalRes = res;
          break;
        }
        currentUrl = new URL(loc, currentUrl).toString();
        continue;
      }

      finalRes = res;
      break;
    }

    const latencyMs = Math.round(performance.now() - start);
    if (!finalRes) {
      return { reachable: false, error: '重定向次数过多', latencyMs, redirectChain };
    }

    const contentType = finalRes.headers.get('content-type') || '';
    let pageTitle = '';
    if (contentType.includes('text/html')) {
      const text = await finalRes.text();
      pageTitle = extractTitle(text.slice(0, 32768));
    }

    const securityHeaders = {
      hsts: finalRes.headers.get('strict-transport-security') || '',
      csp: finalRes.headers.get('content-security-policy') || '',
      xFrameOptions: finalRes.headers.get('x-frame-options') || '',
      xContentTypeOptions: finalRes.headers.get('x-content-type-options') || '',
      referrerPolicy: finalRes.headers.get('referrer-policy') || '',
    };

    return {
      reachable: true,
      statusCode: finalRes.status,
      statusText: finalRes.statusText || '',
      finalUrl: currentUrl,
      latencyMs,
      server: finalRes.headers.get('server') || '',
      poweredBy: finalRes.headers.get('x-powered-by') || '',
      contentType,
      pageTitle,
      redirectChain,
      securityHeaders,
    };
  } catch (err) {
    return {
      reachable: false,
      error: err.message,
      latencyMs: Math.round(performance.now() - start),
      redirectChain,
    };
  }
}

async function checkHttpToHttpsRedirect(domain) {
  try {
    const res = await fetch(`http://${domain}/`, {
      method: 'HEAD',
      redirect: 'manual',
      signal: AbortSignal.timeout(5000),
      headers: { 'User-Agent': 'DomainMonitor/1.0' },
    });
    const loc = res.headers.get('location') || '';
    const redirectsToHttps =
      res.status >= 300 && res.status < 400 && loc.toLowerCase().startsWith('https://');
    return {
      httpStatus: res.status,
      location: loc,
      redirectsToHttps,
    };
  } catch {
    return { httpStatus: null, location: '', redirectsToHttps: false };
  }
}

async function checkWellKnownFile(url) {
  try {
    const res = await fetch(url, {
      method: 'GET',
      redirect: 'follow',
      signal: AbortSignal.timeout(4500),
      headers: { 'User-Agent': 'DomainMonitor/1.0' },
    });
    return { exists: res.status === 200, status: res.status, url };
  } catch {
    return { exists: false, status: null, url };
  }
}

export async function collectHttp(domain) {
  const [httpsResult, httpRedirect, robots, securityTxt] = await Promise.all([
    probeHttps(domain),
    checkHttpToHttpsRedirect(domain),
    checkWellKnownFile(`https://${domain}/robots.txt`),
    checkWellKnownFile(`https://${domain}/.well-known/security.txt`),
  ]);

  return {
    ...httpsResult,
    httpRedirect,
    wellKnown: {
      robotsTxt: robots,
      securityTxt,
    },
  };
}

/**
 * Lookup IP geolocation and ASN using ipwho.is with ipinfo.io fallback.
 */
export async function collectIpIntel(ip) {
  if (!ip) return { available: false };

  try {
    const res = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, {
      signal: AbortSignal.timeout(6000),
      headers: { Accept: 'application/json' },
    });
    if (res.ok) {
      const json = await res.json();
      if (json.success !== false) {
        return {
          available: true,
          ip,
          country: json.country || '',
          countryCode: json.country_code || '',
          region: json.region || '',
          city: json.city || '',
          asn: json.connection?.asn ? `AS${json.connection.asn}` : '',
          org: json.connection?.org || '',
          isp: json.connection?.isp || '',
        };
      }
    }
  } catch {
    // Fallback below
  }

  try {
    const res = await fetch(`https://ipinfo.io/${encodeURIComponent(ip)}/json`, {
      signal: AbortSignal.timeout(6000),
      headers: { Accept: 'application/json' },
    });
    if (res.ok) {
      const json = await res.json();
      const orgParts = String(json.org || '').split(' ');
      const asn = orgParts[0]?.startsWith('AS') ? orgParts[0] : '';
      const org = asn ? orgParts.slice(1).join(' ') : json.org || '';
      return {
        available: true,
        ip,
        country: json.country || '',
        countryCode: json.country || '',
        region: json.region || '',
        city: json.city || '',
        asn,
        org,
        isp: org,
      };
    }
  } catch {
    // Ignore
  }

  return { available: false, ip };
}

/**
 * Check Internet Archive Wayback Machine latest snapshot.
 */
export async function collectWayback(domain) {
  try {
    const res = await fetch(
      `https://archive.org/wayback/available?url=${encodeURIComponent(domain)}`,
      {
        signal: AbortSignal.timeout(6000),
        headers: { Accept: 'application/json' },
      }
    );
    if (!res.ok) return { available: false };
    const json = await res.json();
    const closest = json?.archived_snapshots?.closest;
    if (!closest || !closest.available) {
      return { available: false };
    }
    const ts = String(closest.timestamp || '');
    const formattedDate =
      ts.length >= 8
        ? `${ts.slice(0, 4)}-${ts.slice(4, 6)}-${ts.slice(6, 8)}`
        : ts;
    return {
      available: true,
      url: closest.url,
      timestamp: ts,
      date: formattedDate,
      status: closest.status || '',
    };
  } catch {
    return { available: false };
  }
}
