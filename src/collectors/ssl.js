function isWorkersRuntime() {
  return typeof WebSocketPair !== 'undefined';
}

function parseAltNames(raw) {
  if (!raw) return [];
  const items = Array.isArray(raw) ? raw : String(raw).split(',');
  return items
    .map((part) => String(part).trim())
    .map((part) => part.replace(/^(DNS|IP Address|URI):/i, '').trim())
    .filter(Boolean);
}

function buildChain(leafCert) {
  const chain = [];
  const seen = new Set();
  let current = leafCert;
  while (current && current.fingerprint256 && !seen.has(current.fingerprint256)) {
    seen.add(current.fingerprint256);
    chain.push({
      subjectCN: current.subject?.CN || current.subject?.O || 'Unknown',
      issuerCN: current.issuer?.CN || current.issuer?.O || 'Unknown',
      validFrom: current.valid_from ? new Date(current.valid_from).toISOString() : null,
      validTo: current.valid_to ? new Date(current.valid_to).toISOString() : null,
      fingerprint256: current.fingerprint256,
    });
    current = current.issuerCertificate;
    if (chain.length >= 8) break;
  }
  return chain;
}

async function collectSslViaNodeTls(domain) {
  const { default: tls } = await import('node:tls');

  return new Promise((resolve) => {
    let settled = false;
    const finish = (result) => {
      if (!settled) {
        settled = true;
        resolve(result);
      }
    };

    const socket = tls.connect(
      {
        host: domain,
        port: 443,
        servername: domain,
        rejectUnauthorized: false,
        timeout: 8000,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(true);
          if (!cert || !cert.subject) {
            socket.destroy();
            finish({ available: false, error: '未返回 SSL 证书' });
            return;
          }

          const validFrom = cert.valid_from ? new Date(cert.valid_from).toISOString() : null;
          const validTo = cert.valid_to ? new Date(cert.valid_to).toISOString() : null;
          const daysRemaining = validTo
            ? Math.ceil((Date.parse(validTo) - Date.now()) / (1000 * 60 * 60 * 24))
            : null;

          const cipher = socket.getCipher();
          const protocol = socket.getProtocol();
          const altNames = parseAltNames(cert.subjectaltname);
          const chain = buildChain(cert);

          const result = {
            available: true,
            source: 'TLS-Socket',
            authorized: socket.authorized,
            authorizationError: socket.authorizationError || null,
            protocol: protocol || '',
            cipher: cipher?.name || '',
            subject: {
              CN: cert.subject?.CN || '',
              O: cert.subject?.O || '',
              C: cert.subject?.C || '',
            },
            issuer: {
              CN: cert.issuer?.CN || '',
              O: cert.issuer?.O || '',
              C: cert.issuer?.C || '',
            },
            validFrom,
            validTo,
            daysRemaining,
            serialNumber: cert.serialNumber || '',
            fingerprint256: cert.fingerprint256 || '',
            altNames,
            chain,
          };

          socket.end();
          finish(result);
        } catch (err) {
          socket.destroy();
          finish({ available: false, error: err.message });
        }
      }
    );

    socket.setTimeout(8000, () => {
      socket.destroy();
      finish({ available: false, error: 'TLS 连接超时 (8s)' });
    });

    socket.on('error', (err) => {
      socket.destroy();
      finish({ available: false, error: err.message });
    });
  });
}

async function collectSslViaPublicApi(domain) {
  try {
    const res = await fetch(`https://networkcalc.com/api/security/certificate/${encodeURIComponent(domain)}`, {
      signal: AbortSignal.timeout(9000),
      headers: { Accept: 'application/json' },
    });

    if (!res.ok) {
      throw new Error(`SSL API HTTP ${res.status}`);
    }

    const json = await res.json();
    const cert = json?.certificate;
    if (json?.status !== 'OK' || !cert) {
      throw new Error(json?.message || '未获取到证书详情');
    }

    const validFrom = cert.valid_from ? new Date(cert.valid_from).toISOString() : null;
    const validTo = cert.valid_to ? new Date(cert.valid_to).toISOString() : null;
    const daysRemaining = validTo
      ? Math.ceil((Date.parse(validTo) - Date.now()) / (1000 * 60 * 60 * 24))
      : null;

    // Verify live HTTPS trust via fetch
    let authorized = daysRemaining !== null && daysRemaining > 0;
    let authorizationError = null;
    try {
      await fetch(`https://${domain}/`, {
        method: 'HEAD',
        redirect: 'manual',
        signal: AbortSignal.timeout(5000),
      });
    } catch (err) {
      const msg = String(err?.message || '');
      if (/cert|tls|ssl/i.test(msg)) {
        authorized = false;
        authorizationError = msg;
      }
    }

    return {
      available: true,
      source: 'NetworkCalc-TLS',
      authorized,
      authorizationError,
      protocol: cert.protocol || 'HTTPS',
      cipher: '',
      subject: {
        CN: cert.issued_to || domain,
        O: '',
        C: '',
      },
      issuer: {
        CN: cert.issued_by || '',
        O: cert.issued_by || '',
        C: '',
      },
      validFrom,
      validTo,
      daysRemaining,
      serialNumber: cert.serial_number || '',
      fingerprint256: cert.fingerprint || '',
      altNames: parseAltNames(cert.alternate_names),
      chain: [
        {
          subjectCN: cert.issued_to || domain,
          issuerCN: cert.issued_by || 'Unknown CA',
          validFrom,
          validTo,
          fingerprint256: cert.fingerprint || '',
        },
      ],
    };
  } catch (err) {
    return {
      available: false,
      error: err.message,
    };
  }
}

/**
 * Inspect live TLS certificate on port 443 (Node TLS socket or public TLS probe in Workers).
 */
export async function collectSsl(domain) {
  if (!isWorkersRuntime()) {
    const res = await collectSslViaNodeTls(domain);
    if (res.available) return res;
  }
  return collectSslViaPublicApi(domain);
}
