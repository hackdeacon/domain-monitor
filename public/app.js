const state = {
  runtime: 'node',
  readOnlyConfig: false,
  sseStarted: false,
  autoScannedMissing: false,
  config: null,
  domains: [],
  scanState: { running: false, completed: 0, total: 0 },
  filter: 'all',
  tag: '',
  search: '',
  sort: 'default',
  selectedDomain: null,
  activeTab: 'overview',
  rawWhoisCache: new Map(),
};

const EPP_STATUS_MAP = {
  ok: '正常 (OK)',
  'clienttransferprohibited': '禁止转移 (客户端锁定)',
  'clientdeleteprohibited': '禁止删除 (客户端锁定)',
  'clientupdateprohibited': '禁止更新 (客户端锁定)',
  'clienthold': '客户端暂停解析 (Hold)',
  'clientrenewprohibited': '禁止续费 (客户端)',
  'servertransferprohibited': '禁止转移 (注册局锁定)',
  'serverdeleteprohibited': '禁止删除 (注册局锁定)',
  'serverupdateprohibited': '禁止更新 (注册局锁定)',
  'serverhold': '注册局暂停解析 (Hold)',
  'redemptionperiod': '赎回期 (Redemption)',
  'pendingdelete': '等待删除',
  'autorenewperiod': '自动续费期',
};

const $ = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return escapeHtml(iso);
  return d.toLocaleString('zh-CN', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function formatShortDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return escapeHtml(iso);
  return d.toISOString().slice(0, 10);
}

function faviconUrl(domain) {
  return `https://www.google.com/s2/favicons?domain=${encodeURIComponent(domain)}&sz=64`;
}

function showToast(msg) {
  const el = $('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(el._timer);
  el._timer = setTimeout(() => el.classList.add('hidden'), 2800);
}

function translateEppStatus(code) {
  const normalized = String(code || '').toLowerCase().replace(/\s+/g, '');
  return EPP_STATUS_MAP[normalized] || code;
}

function getThresholds() {
  return state.config?.alertThresholds || { domainExpiryDays: 30, sslExpiryDays: 14 };
}

function isDomainExpiring(item) {
  const days = item.data?.registration?.daysRemaining;
  return typeof days === 'number' && days <= getThresholds().domainExpiryDays;
}

function isSslIssue(item) {
  const ssl = item.data?.ssl;
  if (!item.data || !ssl) return false;
  if (!ssl.available || !ssl.authorized) return true;
  return typeof ssl.daysRemaining === 'number' && ssl.daysRemaining <= getThresholds().sslExpiryDays;
}

function isHttpIssue(item) {
  const http = item.data?.http;
  if (!item.data || !http) return false;
  return !http.reachable || http.statusCode >= 400;
}

async function scanDomainsFromClient(targetDomains) {
  if (!targetDomains.length || state.scanState.running) return;
  state.scanState = {
    running: true,
    completed: 0,
    total: targetDomains.length,
    currentDomains: targetDomains,
  };
  updateScanBanner();

  let index = 0;
  let completed = 0;

  async function worker() {
    while (index < targetDomains.length) {
      const domain = targetDomains[index++];
      try {
        const res = await fetch('/api/refresh', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ domain }),
        });
        if (res.ok) {
          const json = await res.json();
          const item = state.domains.find((d) => d.domain === domain);
          if (item && json.result) {
            item.data = json.result;
          }
        }
      } catch {
        // Continue remaining domains
      } finally {
        completed++;
        state.scanState.completed = completed;
        renderAll();
        if (state.selectedDomain === domain) {
          renderDetailModal();
        }
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(2, targetDomains.length) }, () => worker()));
  state.scanState.running = false;
  state.scanState.currentDomains = [];
  updateScanBanner();
}

async function fetchDashboard() {
  const res = await fetch('/api/dashboard');
  if (!res.ok) throw new Error('无法加载监控数据');
  const payload = await res.json();
  state.runtime = payload.runtime || payload.config?.runtime || 'node';
  state.readOnlyConfig = Boolean(payload.config?.readOnly);
  state.config = payload.config;
  state.domains = payload.domains;
  if (!state.scanState.running) {
    state.scanState = payload.scanState;
  }
  renderAll();
  if (state.selectedDomain) {
    renderDetailModal();
  }

  if (state.runtime !== 'cloudflare' && !state.sseStarted) {
    state.sseStarted = true;
    initSse();
  }

  if (state.runtime === 'cloudflare' && !state.autoScannedMissing) {
    state.autoScannedMissing = true;
    const missing = state.domains.filter((d) => !d.data).map((d) => d.domain);
    if (missing.length > 0) {
      scanDomainsFromClient(missing);
    }
  }
}

function updateScanBanner() {
  const wrap = $('scanProgressWrap');
  const text = $('scanProgressText');
  const btn = $('btnRefreshAll');
  const label = $('refreshAllLabel');
  if (state.scanState?.running) {
    wrap.classList.remove('hidden');
    text.textContent = `扫描中 ${state.scanState.completed}/${state.scanState.total}`;
    btn.disabled = true;
    btn.classList.add('is-spinning');
    if (label) label.textContent = '扫描中';
  } else {
    wrap.classList.add('hidden');
    btn.disabled = false;
    btn.classList.remove('is-spinning');
    if (label) label.textContent = '刷新全部';
  }
}

function renderHeaderAndKpis() {
  const cfg = state.config;
  if (cfg) {
    const labelPath = cfg.configPath?.includes('domains.json') ? 'domains.json' : (cfg.configPath || 'domains.json');
    $('configPathLabel').textContent = labelPath;
    $('refreshIntervalLabel').textContent = cfg.refreshIntervalMinutes;
  }

  const total = state.domains.length;
  const domainExpiring = state.domains.filter(isDomainExpiring).length;
  const sslIssues = state.domains.filter(isSslIssue).length;
  const httpIssues = state.domains.filter(isHttpIssue).length;
  const alerts = state.domains.filter((d) => isDomainExpiring(d) || isSslIssue(d) || isHttpIssue(d)).length;
  const totalSubs = state.domains.reduce((sum, d) => sum + (d.data?.ct?.totalSubdomainsCount || 0), 0);

  $('countAll').textContent = total;
  $('countAlerts').textContent = alerts;
  $('countDomain').textContent = domainExpiring;
  $('countSsl').textContent = sslIssues;
  $('countHttp').textContent = httpIssues;
  $('footerStats').textContent = `已监控 ${total} 个域名 · 发现 ${totalSubs.toLocaleString('zh-CN')} 个公开子域名`;

  // Populate tag filter (hide when no tags configured)
  const tags = new Set();
  for (const d of state.domains) {
    for (const t of d.tags || []) tags.add(t);
  }
  const tagSelect = $('tagFilter');
  const prev = state.tag;
  tagSelect.innerHTML = `<option value="">全部标签</option>` + [...tags].sort().map((t) => `<option value="${escapeHtml(t)}">${escapeHtml(t)}</option>`).join('');
  tagSelect.value = tags.has(prev) ? prev : '';
  state.tag = tagSelect.value;
  tagSelect.classList.toggle('hidden', tags.size === 0);

  const rtBadge = $('runtimeBadge');
  if (rtBadge) {
    rtBadge.textContent = state.runtime === 'cloudflare' ? '· Cloudflare' : '';
  }

  $('btnAddDomain').classList.toggle('hidden', state.readOnlyConfig);
  const editLabel = $('editConfigLabel');
  if (editLabel) {
    editLabel.textContent = state.readOnlyConfig ? '查看配置' : 'domains.json';
  }

  updateScanBanner();
}

function getFilteredSortedDomains() {
  const q = state.search.trim().toLowerCase();
  let list = state.domains.filter((item) => {
    if (state.filter === 'alerts' && !isDomainExpiring(item) && !isSslIssue(item) && !isHttpIssue(item)) {
      return false;
    }
    if (state.filter === 'domain_expiring' && !isDomainExpiring(item)) return false;
    if (state.filter === 'ssl_issue' && !isSslIssue(item)) return false;
    if (state.filter === 'http_issue' && !isHttpIssue(item)) return false;
    if (state.tag && !(item.tags || []).includes(state.tag)) return false;

    if (q) {
      const hay = [
        item.domain,
        item.name,
        item.notes,
        ...(item.tags || []),
        item.data?.registration?.registrar,
        item.data?.ipIntel?.ip,
        item.data?.ipIntel?.org,
        item.data?.ipIntel?.country,
        ...(item.data?.ct?.subdomains || []).slice(0, 80),
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (state.sort === 'domain_expiry') {
    list = [...list].sort((a, b) => (a.data?.registration?.daysRemaining ?? 999999) - (b.data?.registration?.daysRemaining ?? 999999));
  } else if (state.sort === 'ssl_expiry') {
    list = [...list].sort((a, b) => (a.data?.ssl?.daysRemaining ?? 999999) - (b.data?.ssl?.daysRemaining ?? 999999));
  } else if (state.sort === 'health_asc') {
    list = [...list].sort((a, b) => (a.data?.health?.score ?? -1) - (b.data?.health?.score ?? -1));
  } else if (state.sort === 'latency_desc') {
    list = [...list].sort((a, b) => (b.data?.http?.latencyMs ?? -1) - (a.data?.http?.latencyMs ?? -1));
  } else if (state.sort === 'subdomains_desc') {
    list = [...list].sort((a, b) => (b.data?.ct?.totalSubdomainsCount ?? -1) - (a.data?.ct?.totalSubdomainsCount ?? -1));
  }

  return list;
}

function renderDaysBadge(days, warnThreshold) {
  if (typeof days !== 'number') {
    return `<span class="badge badge-muted">未知</span>`;
  }
  if (days <= 0) {
    return `<span class="badge badge-danger">已过期 (${Math.abs(days)}天前)</span>`;
  }
  if (days <= warnThreshold) {
    return `<span class="badge badge-warn">剩余 ${days} 天</span>`;
  }
  return `<span class="badge badge-ok">剩余 ${days} 天</span>`;
}

function renderDomainTable() {
  const tbody = $('domainTableBody');
  const rows = getFilteredSortedDomains();
  const thresholds = getThresholds();

  if (state.domains.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-state">暂无监控域名，请点击右上角「+ 添加域名」或编辑 <code>domains.json</code>。</td></tr>`;
    return;
  }

  if (rows.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-state">没有符合当前筛选条件的域名。</td></tr>`;
    return;
  }

  tbody.innerHTML = rows
    .map((item) => {
      const d = item.data;
      const reg = d?.registration;
      const ssl = d?.ssl;
      const http = d?.http;
      const ip = d?.ipIntel;
      const ct = d?.ct;

      const sublineParts = [...(item.tags || []), item.notes].filter(Boolean);
      const sublineText = sublineParts.join(' · ');

      // 1. Domain expiry
      let regHtml = `<div class="metric-primary"><span class="status-dot"></span><span>待扫描</span></div>`;
      if (d) {
        const days = reg?.daysRemaining;
        let dotClass = 'ok';
        let label = '未知';
        let textClass = '';
        if (typeof days === 'number') {
          if (days <= 0) {
            dotClass = 'danger';
            label = `已过期 ${Math.abs(days)} 天`;
            textClass = 'text-danger';
          } else if (days <= thresholds.domainExpiryDays) {
            dotClass = 'warn';
            label = `剩余 ${days} 天`;
            textClass = 'text-warn';
          } else {
            label = `剩余 ${days} 天`;
          }
        } else {
          dotClass = '';
        }
        const sub = [formatShortDate(reg?.expiresAt), reg?.registrar].filter((v) => v && v !== '—').join(' · ') || reg?.error || '无注册商信息';
        regHtml = `
          <div class="metric-primary"><span class="status-dot ${dotClass}"></span><span class="${textClass}">${label}</span></div>
          <div class="metric-secondary" title="${escapeHtml(sub)}">${escapeHtml(sub)}</div>
        `;
      }

      // 2. SSL
      let sslHtml = `<div class="metric-primary"><span class="status-dot"></span><span>—</span></div>`;
      if (d) {
        if (ssl?.available) {
          const days = ssl.daysRemaining;
          let dotClass = 'ok';
          let textClass = '';
          let label = typeof days === 'number' ? `剩余 ${days} 天` : '有效';
          if (!ssl.authorized) {
            dotClass = 'danger';
            textClass = 'text-danger';
            label = '证书异常';
          } else if (typeof days === 'number' && days <= 0) {
            dotClass = 'danger';
            textClass = 'text-danger';
            label = '已过期';
          } else if (typeof days === 'number' && days <= thresholds.sslExpiryDays) {
            dotClass = 'warn';
            textClass = 'text-warn';
          }
          const sub = [ssl.issuer?.O || ssl.issuer?.CN, ssl.protocol].filter(Boolean).join(' · ') || `到期 ${formatShortDate(ssl.validTo)}`;
          sslHtml = `
            <div class="metric-primary"><span class="status-dot ${dotClass}"></span><span class="${textClass}">${label}</span></div>
            <div class="metric-secondary" title="${escapeHtml(sub)}">${escapeHtml(sub)}</div>
          `;
        } else {
          sslHtml = `
            <div class="metric-primary"><span class="status-dot danger"></span><span class="text-danger">不可用</span></div>
            <div class="metric-secondary" title="${escapeHtml(ssl?.error || '')}">${escapeHtml(ssl?.error || '连接失败')}</div>
          `;
        }
      }

      // 3. HTTP & Node
      let httpHtml = `<div class="metric-primary"><span class="status-dot"></span><span>—</span></div>`;
      if (d) {
        const ipLine = [ip?.ip, ip?.countryCode || ip?.country, ip?.asn].filter(Boolean).join(' · ');
        if (http?.reachable) {
          const dotClass = http.statusCode >= 400 ? 'danger' : 'ok';
          const textClass = http.statusCode >= 400 ? 'text-danger' : '';
          httpHtml = `
            <div class="metric-primary"><span class="status-dot ${dotClass}"></span><span class="${textClass} mono">${http.statusCode}</span><span class="cell-sub mono">${http.latencyMs}ms</span></div>
            <div class="metric-secondary mono" title="${escapeHtml(ipLine)}">${escapeHtml(ipLine || http.server || '—')}</div>
          `;
        } else {
          httpHtml = `
            <div class="metric-primary"><span class="status-dot danger"></span><span class="text-danger">不可达</span></div>
            <div class="metric-secondary" title="${escapeHtml(http?.error || ipLine)}">${escapeHtml(ipLine || http?.error || '访问失败')}</div>
          `;
        }
      }

      // 4. Security & CT
      let intelHtml = `<div class="metric-primary"><span>—</span></div>`;
      if (d) {
        const score = d.health?.score ?? 0;
        const subCount = ct?.totalSubdomainsCount ?? 0;
        const dnsSec = d.dns?.security || {};
        const enabledFlags = [
          (reg?.dnssecSigned || dnsSec.hasDNSSEC) ? 'DNSSEC' : '',
          dnsSec.hasSPF ? 'SPF' : '',
          dnsSec.hasDMARC ? 'DMARC' : '',
          http?.securityHeaders?.hsts ? 'HSTS' : '',
        ].filter(Boolean);
        intelHtml = `
          <div class="metric-primary"><span>${score} 分</span><span class="cell-sub">· ${subCount} 子域</span></div>
          <div class="metric-secondary">${escapeHtml(enabledFlags.join(' · ') || '基础配置')}</div>
        `;
      }

      return `
        <tr data-domain="${escapeHtml(item.domain)}">
          <td>
            <div class="domain-cell">
              <img class="favicon" src="${faviconUrl(item.domain)}" alt="" loading="lazy" />
              <div>
                <div class="domain-title-line">
                  <span class="domain-name">${escapeHtml(item.domain)}</span>
                  ${item.name ? `<span class="domain-alias">${escapeHtml(item.name)}</span>` : ''}
                </div>
                ${sublineText ? `<div class="domain-subline" title="${escapeHtml(sublineText)}">${escapeHtml(sublineText)}</div>` : ''}
              </div>
            </div>
          </td>
          <td>${regHtml}</td>
          <td>${sslHtml}</td>
          <td>${httpHtml}</td>
          <td>${intelHtml}</td>
          <td class="col-actions">
            <div class="row-actions">
              <button class="icon-btn" data-action="refresh" data-domain="${escapeHtml(item.domain)}" title="刷新此域名" aria-label="刷新">↻</button>
              ${state.readOnlyConfig ? '' : `<button class="icon-btn danger" data-action="delete" data-domain="${escapeHtml(item.domain)}" title="删除" aria-label="删除">✕</button>`}
            </div>
          </td>
        </tr>
      `;
    })
    .join('');
}

function renderAll() {
  renderHeaderAndKpis();
  renderDomainTable();
}

/* Detail Modal Rendering */
function openDetailModal(domain) {
  state.selectedDomain = domain;
  state.activeTab = 'overview';
  document.querySelectorAll('.tab-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.tab === 'overview');
  });
  $('detailModal').classList.remove('hidden');
  renderDetailModal();
}

function closeDetailModal() {
  state.selectedDomain = null;
  $('detailModal').classList.add('hidden');
}

function renderOverviewTab(item) {
  const d = item.data;
  if (!d) {
    return `<div class="empty-state">该域名尚未完成首次扫描，请点击右上角「刷新此域名」。</div>`;
  }
  const reg = d.registration || {};
  const checks = d.health?.checks || [];
  const cachedWhois = state.rawWhoisCache.get(item.domain) || reg.whoisRaw || '';

  return `
    <div class="section-block">
      <h3 class="section-title">综合安全与合规检查 (${d.health?.score ?? 0}/100)</h3>
      <div class="check-grid">
        ${checks
          .map(
            (c) => `
          <div class="check-item">
            <span class="check-dot ${c.ok ? 'ok' : 'fail'}">${c.ok ? '✓' : '!'}</span>
            <span>${escapeHtml(c.label)}</span>
          </div>`
          )
          .join('')}
      </div>
    </div>

    <div class="section-block">
      <h3 class="section-title">
        <span>域名注册信息 (${escapeHtml(reg.source || '未知来源')})</span>
        ${reg.sourceUrl && reg.sourceUrl.startsWith('http') ? `<a class="ext-link" href="${escapeHtml(reg.sourceUrl)}" target="_blank" rel="noopener noreferrer">查看 RDAP 源 ↗</a>` : ''}
      </h3>
      <div class="kv-grid">
        <div class="kv-item"><div class="kv-label">注册商 (Registrar)</div><div class="kv-val">${escapeHtml(reg.registrar || '—')}</div></div>
        <div class="kv-item"><div class="kv-label">注册日期</div><div class="kv-val">${formatDate(reg.createdAt)}</div></div>
        <div class="kv-item"><div class="kv-label">最后更新</div><div class="kv-val">${formatDate(reg.updatedAt)}</div></div>
        <div class="kv-item"><div class="kv-label">到期日期</div><div class="kv-val">${formatDate(reg.expiresAt)} ${renderDaysBadge(reg.daysRemaining, getThresholds().domainExpiryDays)}</div></div>
        <div class="kv-item"><div class="kv-label">DNSSEC 状态</div><div class="kv-val">${reg.dnssecSigned ? '已签名 (Signed)' : '未签名'}</div></div>
        <div class="kv-item"><div class="kv-label">滥用举报联系 (Abuse)</div><div class="kv-val">${escapeHtml(reg.abuseContact || '—')}</div></div>
      </div>
    </div>

    <div class="section-block">
      <h3 class="section-title">域名状态 (EPP Status) & 权威域名服务器 (NS)</h3>
      <div class="chip-grid" style="margin-bottom:10px;">
        ${
          (reg.statuses || []).length > 0
            ? reg.statuses.map((s) => `<span class="tag-chip" title="${escapeHtml(s)}">${escapeHtml(translateEppStatus(s))}</span>`).join('')
            : '<span class="cell-sub">无状态信息</span>'
        }
      </div>
      <div class="chip-grid">
        ${
          (reg.nameservers || []).length > 0
            ? reg.nameservers.map((ns) => `<span class="subdomain-chip">${escapeHtml(ns)}</span>`).join('')
            : '<span class="cell-sub">无 NS 信息</span>'
        }
      </div>
    </div>

    <div class="section-block">
      <h3 class="section-title">
        <span>原始 WHOIS / RDAP 数据</span>
        <div style="display:flex;gap:8px;">
          <button id="btnLoadRawWhois" class="btn btn-secondary btn-sm">实时查询 WHOIS 原始文本</button>
          ${reg.rawRdap ? `<button id="btnToggleRdapJson" class="btn btn-secondary btn-sm">展开/收起 RDAP JSON</button>` : ''}
        </div>
      </h3>
      <pre id="rawWhoisBox" class="raw-box ${cachedWhois ? '' : 'hidden'}">${escapeHtml(cachedWhois)}</pre>
      ${
        reg.rawRdap
          ? `<pre id="rawRdapBox" class="raw-box hidden" style="margin-top:8px;">${escapeHtml(JSON.stringify(reg.rawRdap, null, 2))}</pre>`
          : ''
      }
    </div>
  `;
}

function renderSslTab(item) {
  const ssl = item.data?.ssl;
  if (!ssl) return `<div class="empty-state">暂无 SSL 数据。</div>`;
  if (!ssl.available) {
    return `<div class="empty-state">无法建立 TLS 连接：${escapeHtml(ssl.error || '未知错误')}</div>`;
  }

  return `
    <div class="section-block">
      <h3 class="section-title">证书详情</h3>
      <div class="kv-grid">
        <div class="kv-item"><div class="kv-label">信任校验</div><div class="kv-val">${ssl.authorized ? '<span class="badge badge-ok">受信任</span>' : `<span class="badge badge-danger">异常: ${escapeHtml(ssl.authorizationError)}</span>`}</div></div>
        <div class="kv-item"><div class="kv-label">剩余有效期</div><div class="kv-val">${renderDaysBadge(ssl.daysRemaining, getThresholds().sslExpiryDays)}</div></div>
        <div class="kv-item"><div class="kv-label">协议与套件</div><div class="kv-val mono">${escapeHtml([ssl.protocol, ssl.cipher].filter(Boolean).join(' / ') || '—')}</div></div>
        <div class="kv-item"><div class="kv-label">颁发给 (Subject CN)</div><div class="kv-val mono">${escapeHtml(ssl.subject?.CN || ssl.subject?.O || '—')}</div></div>
        <div class="kv-item"><div class="kv-label">签发机构 (Issuer)</div><div class="kv-val">${escapeHtml([ssl.issuer?.O, ssl.issuer?.CN].filter(Boolean).join(' · ') || '—')}</div></div>
        <div class="kv-item"><div class="kv-label">生效时间</div><div class="kv-val">${formatDate(ssl.validFrom)}</div></div>
        <div class="kv-item"><div class="kv-label">失效时间</div><div class="kv-val">${formatDate(ssl.validTo)}</div></div>
        <div class="kv-item"><div class="kv-label">序列号 (Serial)</div><div class="kv-val mono" style="font-size:11.5px;">${escapeHtml(ssl.serialNumber || '—')}</div></div>
        <div class="kv-item" style="grid-column: 1 / -1;"><div class="kv-label">SHA-256 指纹</div><div class="kv-val mono" style="font-size:11.5px;">${escapeHtml(ssl.fingerprint256 || '—')}</div></div>
      </div>
    </div>

    <div class="section-block">
      <h3 class="section-title">备用名称 SANs (${(ssl.altNames || []).length})</h3>
      <div class="chip-grid">
        ${(ssl.altNames || []).map((n) => `<span class="subdomain-chip">${escapeHtml(n)}</span>`).join('') || '<span class="cell-sub">无</span>'}
      </div>
    </div>

    <div class="section-block">
      <h3 class="section-title">证书信任链 (${(ssl.chain || []).length} 级)</h3>
      <div class="chain-list">
        ${(ssl.chain || [])
          .map(
            (c, idx) => `
          <div class="chain-step">
            <div><strong>#${idx + 1} ${escapeHtml(c.subjectCN)}</strong></div>
            <div class="cell-sub">签发者：${escapeHtml(c.issuerCN)} · 有效期至 ${formatShortDate(c.validTo)}</div>
            <div class="cell-sub mono" style="font-size:11px;">SHA-256: ${escapeHtml(c.fingerprint256)}</div>
          </div>`
          )
          .join('')}
      </div>
    </div>
  `;
}

function renderCtTab(item) {
  const ct = item.data?.ct;
  if (!ct) return `<div class="empty-state">暂无 CT 日志数据。</div>`;

  const subs = ct.subdomains || [];
  const certs = ct.recentCertificates || [];

  return `
    <div class="section-block">
      <h3 class="section-title">
        <span>证书透明度 (CT) 子域名发现 · 数据源：${escapeHtml(ct.source)}</span>
        <div style="display:flex;gap:8px;align-items:center;">
          <button id="btnCopySubdomains" class="btn btn-secondary btn-sm">复制全部子域名</button>
          <a class="ext-link" href="${escapeHtml(ct.queryUrl || '#')}" target="_blank" rel="noopener noreferrer">在 crt.sh 打开 ↗</a>
        </div>
      </h3>
      ${ct.error ? `<div class="form-error" style="margin-bottom:10px;">查询警告：${escapeHtml(ct.error)}</div>` : ''}
      ${ct.primaryWarning ? `<div class="cell-sub" style="margin-bottom:8px;">主源回退提示 (${escapeHtml(ct.primaryWarning)})，已自动切换至 ${escapeHtml(ct.source)}。</div>` : ''}
      <p class="cell-sub" style="margin-bottom:10px;">
        共扫描到 <strong>${ct.totalCertificatesSeen || 0}</strong> 条证书记录，提取唯一子域名 <strong>${ct.totalSubdomainsCount || 0}</strong> 个${ct.truncated ? `（当前界面展示前 ${subs.length} 个）` : ''}。
      </p>
      <div style="margin-bottom:10px;">
        <input id="ctSubSearch" type="search" placeholder="筛选已发现的子域名..." style="width:100%;max-width:340px;background:var(--canvas);border:1px solid var(--border-input);color:var(--ink);padding:7px 12px;border-radius:999px;font-size:12.5px;outline:none;" />
      </div>
      <div id="ctSubGrid" class="chip-grid">
        ${
          subs.length > 0
            ? subs
                .map((s) => {
                  const href = s.startsWith('*.') ? `https://${s.slice(2)}` : `https://${s}`;
                  return `<a class="subdomain-chip" href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer">${escapeHtml(s)}</a>`;
                })
                .join('')
            : '<span class="cell-sub">未发现公开 CT 子域名记录</span>'
        }
      </div>
    </div>

    <div class="section-block">
      <h3 class="section-title">最近签发的 CT 证书记录 (${certs.length})</h3>
      ${
        certs.length > 0
          ? `<table class="sub-table">
              <thead>
                <tr>
                  <th>通用名称 (CN)</th>
                  <th>签发机构</th>
                  <th>生效时间</th>
                  <th>过期时间</th>
                  <th>详情</th>
                </tr>
              </thead>
              <tbody>
                ${certs
                  .map(
                    (c) => `
                  <tr>
                    <td class="mono">${escapeHtml(c.commonName || '—')}</td>
                    <td>${escapeHtml(c.issuerName || '—')}</td>
                    <td>${formatShortDate(c.notBefore)}</td>
                    <td>${formatShortDate(c.notAfter)}</td>
                    <td>${c.url ? `<a class="ext-link" href="${escapeHtml(c.url)}" target="_blank" rel="noopener noreferrer">查看</a>` : '—'}</td>
                  </tr>`
                  )
                  .join('')}
              </tbody>
            </table>`
          : '<div class="cell-sub">暂无证书历史记录</div>'
      }
    </div>
  `;
}

function renderDnsTab(item) {
  const dns = item.data?.dns;
  if (!dns) return `<div class="empty-state">暂无 DNS 解析数据。</div>`;

  const sec = dns.security || {};
  const records = dns.records || {};
  const types = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'DMARC', 'CAA', 'SOA', 'DS'];

  return `
    <div class="section-block">
      <h3 class="section-title">邮件与 DNS 安全配置</h3>
      <div class="kv-grid">
        <div class="kv-item"><div class="kv-label">SPF 记录</div><div class="kv-val">${sec.hasSPF ? `<span class="badge badge-ok">已配置</span><div class="cell-sub mono">${escapeHtml(sec.spfRecord)}</div>` : '<span class="badge badge-warn">未配置</span>'}</div></div>
        <div class="kv-item"><div class="kv-label">DMARC 策略 (_dmarc)</div><div class="kv-val">${sec.hasDMARC ? `<span class="badge badge-ok">已配置 (${escapeHtml(sec.dmarcPolicy || 'active')})</span><div class="cell-sub mono">${escapeHtml(sec.dmarcRecord)}</div>` : '<span class="badge badge-warn">未配置</span>'}</div></div>
        <div class="kv-item"><div class="kv-label">CAA 证书授权</div><div class="kv-val">${sec.hasCAA ? '<span class="badge badge-ok">已限制签发机构</span>' : '<span class="badge badge-muted">未配置</span>'}</div></div>
        <div class="kv-item"><div class="kv-label">DNSSEC / IPv6</div><div class="kv-val">${sec.hasDNSSEC ? '<span class="badge badge-ok">DNSSEC 已启用</span>' : '<span class="badge badge-muted">DNSSEC 未启用</span>'} ${sec.hasIPv6 ? '<span class="badge badge-ok">支持 IPv6</span>' : '<span class="badge badge-muted">仅 IPv4</span>'}</div></div>
      </div>
    </div>

    <div class="section-block">
      <h3 class="section-title">全部 DNS 记录 (通过公共 DoH 查询)</h3>
      <table class="sub-table">
        <thead>
          <tr>
            <th style="width:90px;">类型</th>
            <th style="width:80px;">TTL</th>
            <th>记录值</th>
          </tr>
        </thead>
        <tbody>
          ${
            types
              .flatMap((t) =>
                (records[t] || []).map(
                  (r) => `
                  <tr>
                    <td><span class="tag-chip mono">${escapeHtml(t)}</span></td>
                    <td class="mono">${escapeHtml(r.ttl ?? '—')}</td>
                    <td class="mono">${escapeHtml(r.data)}</td>
                  </tr>`
                )
              )
              .join('') || '<tr><td colspan="3" class="cell-sub">未查询到任何公开 DNS 记录</td></tr>'
          }
        </tbody>
      </table>
    </div>
  `;
}

function renderHttpTab(item) {
  const http = item.data?.http;
  const ip = item.data?.ipIntel;
  const wb = item.data?.wayback;

  if (!http && !ip) return `<div class="empty-state">暂无 HTTP 与 IP 情报数据。</div>`;

  const secHeaders = http?.securityHeaders || {};
  const headerRows = [
    ['Strict-Transport-Security (HSTS)', secHeaders.hsts],
    ['Content-Security-Policy (CSP)', secHeaders.csp],
    ['X-Frame-Options', secHeaders.xFrameOptions],
    ['X-Content-Type-Options', secHeaders.xContentTypeOptions],
    ['Referrer-Policy', secHeaders.referrerPolicy],
  ];

  return `
    <div class="section-block">
      <h3 class="section-title">HTTP / HTTPS 探测结果</h3>
      <div class="kv-grid">
        <div class="kv-item"><div class="kv-label">可达状态</div><div class="kv-val">${http?.reachable ? `<span class="badge badge-ok">HTTP ${http.statusCode}</span>` : `<span class="badge badge-danger">不可达 (${escapeHtml(http?.error || '')})</span>`}</div></div>
        <div class="kv-item"><div class="kv-label">响应耗时</div><div class="kv-val mono">${http?.latencyMs ?? '—'} ms</div></div>
        <div class="kv-item"><div class="kv-label">HTTP → HTTPS 跳转</div><div class="kv-val">${http?.httpRedirect?.redirectsToHttps ? '<span class="badge badge-ok">自动跳转 HTTPS</span>' : '<span class="badge badge-warn">未自动跳转</span>'}</div></div>
        <div class="kv-item"><div class="kv-label">Server 响应头</div><div class="kv-val mono">${escapeHtml(http?.server || '未暴露')}</div></div>
        <div class="kv-item" style="grid-column: span 2;"><div class="kv-label">最终地址 & 页面标题</div><div class="kv-val">${escapeHtml(http?.finalUrl || '—')}${http?.pageTitle ? `<div class="cell-sub">${escapeHtml(http.pageTitle)}</div>` : ''}</div></div>
      </div>
    </div>

    <div class="section-block">
      <h3 class="section-title">HTTP 安全响应头</h3>
      <table class="sub-table">
        <thead><tr><th style="width:240px;">Header</th><th>值</th></tr></thead>
        <tbody>
          ${headerRows
            .map(
              ([name, val]) => `
            <tr>
              <td class="mono">${escapeHtml(name)}</td>
              <td class="mono">${val ? escapeHtml(val) : '<span class="cell-sub">未设置</span>'}</td>
            </tr>`
            )
            .join('')}
        </tbody>
      </table>
    </div>

    <div class="section-block">
      <h3 class="section-title">IP 地理归属与 ASN 网络信息</h3>
      <div class="kv-grid">
        <div class="kv-item"><div class="kv-label">主解析 IP</div><div class="kv-val mono">${escapeHtml(ip?.ip || '—')}</div></div>
        <div class="kv-item"><div class="kv-label">国家 / 城市</div><div class="kv-val">${escapeHtml([ip?.country, ip?.region, ip?.city].filter(Boolean).join(' · ') || '—')}</div></div>
        <div class="kv-item"><div class="kv-label">ASN 自治域</div><div class="kv-val mono">${escapeHtml(ip?.asn || '—')}</div></div>
        <div class="kv-item"><div class="kv-label">运营商 / 组织</div><div class="kv-val">${escapeHtml(ip?.org || ip?.isp || '—')}</div></div>
      </div>
    </div>

    <div class="section-block">
      <h3 class="section-title">公开文件与历史存档 (Wayback Machine)</h3>
      <div class="kv-grid">
        <div class="kv-item">
          <div class="kv-label">robots.txt</div>
          <div class="kv-val">${http?.wellKnown?.robotsTxt?.exists ? `<a class="ext-link" href="${escapeHtml(http.wellKnown.robotsTxt.url)}" target="_blank" rel="noopener noreferrer">存在 (HTTP 200) ↗</a>` : '不存在或不可访问'}</div>
        </div>
        <div class="kv-item">
          <div class="kv-label">.well-known/security.txt</div>
          <div class="kv-val">${http?.wellKnown?.securityTxt?.exists ? `<a class="ext-link" href="${escapeHtml(http.wellKnown.securityTxt.url)}" target="_blank" rel="noopener noreferrer">已配置 (HTTP 200) ↗</a>` : '未配置'}</div>
        </div>
        <div class="kv-item" style="grid-column: span 2;">
          <div class="kv-label">Internet Archive 网页快照</div>
          <div class="kv-val">${wb?.available ? `<a class="ext-link" href="${escapeHtml(wb.url)}" target="_blank" rel="noopener noreferrer">最近快照：${escapeHtml(wb.date)} ↗</a>` : '暂无公开历史快照'}</div>
        </div>
      </div>
    </div>
  `;
}

function renderDetailModal() {
  const item = state.domains.find((d) => d.domain === state.selectedDomain);
  if (!item) return;

  $('detailFavicon').src = faviconUrl(item.domain);
  $('detailDomainTitle').textContent = item.domain;
  $('detailExternalLink').href = `https://${item.domain}`;

  const score = item.data?.health?.score;
  const badge = $('detailHealthBadge');
  if (typeof score === 'number') {
    badge.textContent = `健康分 ${score}/100`;
    badge.className = `badge ${score >= 80 ? 'badge-ok' : score >= 55 ? 'badge-warn' : 'badge-danger'}`;
  } else {
    badge.textContent = '待扫描';
    badge.className = 'badge badge-muted';
  }

  $('detailSubtitle').textContent = item.data
    ? `上次扫描：${formatDate(item.data.lastCheckedAt)} · 耗时 ${item.data.scanDurationMs} ms`
    : '尚未扫描';

  $('tabCtCount').textContent = item.data?.ct?.totalSubdomainsCount ?? 0;

  const body = $('detailBody');
  if (state.activeTab === 'overview') body.innerHTML = renderOverviewTab(item);
  else if (state.activeTab === 'ssl') body.innerHTML = renderSslTab(item);
  else if (state.activeTab === 'ct') body.innerHTML = renderCtTab(item);
  else if (state.activeTab === 'dns') body.innerHTML = renderDnsTab(item);
  else if (state.activeTab === 'http') body.innerHTML = renderHttpTab(item);

  // Bind tab-specific listeners
  const btnRawWhois = $('btnLoadRawWhois');
  if (btnRawWhois) {
    btnRawWhois.onclick = async () => {
      const box = $('rawWhoisBox');
      btnRawWhois.disabled = true;
      btnRawWhois.textContent = '查询 WHOIS 中...';
      try {
        const res = await fetch(`/api/domain/${encodeURIComponent(item.domain)}/whois`);
        const json = await res.json();
        if (!res.ok) throw new Error(json.error || '查询失败');
        state.rawWhoisCache.set(item.domain, json.raw || '(无返回内容)');
        box.textContent = state.rawWhoisCache.get(item.domain);
        box.classList.remove('hidden');
      } catch (err) {
        showToast(`WHOIS 查询失败: ${err.message}`);
      } finally {
        btnRawWhois.disabled = false;
        btnRawWhois.textContent = '实时查询 WHOIS 原始文本';
      }
    };
  }

  const btnToggleRdap = $('btnToggleRdapJson');
  if (btnToggleRdap) {
    btnToggleRdap.onclick = () => {
      $('rawRdapBox')?.classList.toggle('hidden');
    };
  }

  const ctSearch = $('ctSubSearch');
  if (ctSearch) {
    ctSearch.oninput = () => {
      const q = ctSearch.value.trim().toLowerCase();
      const subs = (item.data?.ct?.subdomains || []).filter((s) => s.includes(q));
      $('ctSubGrid').innerHTML =
        subs
          .map((s) => {
            const href = s.startsWith('*.') ? `https://${s.slice(2)}` : `https://${s}`;
            return `<a class="subdomain-chip" href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer">${escapeHtml(s)}</a>`;
          })
          .join('') || '<span class="cell-sub">无匹配子域名</span>';
    };
  }

  const btnCopySubs = $('btnCopySubdomains');
  if (btnCopySubs) {
    btnCopySubs.onclick = async () => {
      const subs = item.data?.ct?.subdomains || [];
      if (subs.length === 0) return showToast('没有可复制的子域名');
      await navigator.clipboard.writeText(subs.join('\n'));
      showToast(`已复制 ${subs.length} 个子域名`);
    };
  }
}

/* Event Bindings */
function initEvents() {
  // Theme (Sky light by default, Harness dark inversion toggle)
  const savedTheme = localStorage.getItem('dw_theme') || 'light';
  document.documentElement.setAttribute('data-theme', savedTheme);
  $('btnThemeToggle').onclick = () => {
    const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem('dw_theme', next);
  };

  // Search & filters
  $('searchInput').oninput = (e) => {
    state.search = e.target.value;
    renderDomainTable();
  };

  document.querySelectorAll('.filter-tab').forEach((btn) => {
    btn.onclick = () => {
      document.querySelectorAll('.filter-tab').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      state.filter = btn.dataset.filter;
      renderDomainTable();
    };
  });

  $('tagFilter').onchange = (e) => {
    state.tag = e.target.value;
    renderDomainTable();
  };

  $('sortSelect').onchange = (e) => {
    state.sort = e.target.value;
    renderDomainTable();
  };

  // Table row click & actions
  $('domainTableBody').onclick = async (e) => {
    const btn = e.target.closest('[data-action]');
    if (btn) {
      e.stopPropagation();
      const action = btn.dataset.action;
      const domain = btn.dataset.domain;

      if (action === 'refresh') {
        btn.disabled = true;
        btn.textContent = '…';
        try {
          await fetch('/api/refresh', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain }),
          });
          await fetchDashboard();
          showToast(`${domain} 已刷新`);
        } catch (err) {
          showToast(`刷新失败: ${err.message}`);
        } finally {
          btn.disabled = false;
          btn.textContent = '↻';
        }
      } else if (action === 'delete') {
        if (!confirm(`确定从 domains.json 中移除 ${domain} 吗？`)) return;
        await fetch(`/api/domains/${encodeURIComponent(domain)}`, { method: 'DELETE' });
        await fetchDashboard();
        showToast(`已移除 ${domain}`);
      }
      return;
    }

    const row = e.target.closest('tr[data-domain]');
    if (row) {
      openDetailModal(row.dataset.domain);
    }
  };

  // Topbar actions
  $('btnRefreshAll').onclick = async () => {
    if (state.runtime === 'cloudflare') {
      const targets = state.domains.map((d) => d.domain);
      if (!targets.length) return;
      showToast(`开始逐个刷新 ${targets.length} 个监控域名`);
      await scanDomainsFromClient(targets);
      showToast('全部域名刷新完成');
      return;
    }

    const res = await fetch('/api/refresh', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    });
    if (res.ok) {
      showToast('已开始扫描所有监控域名');
    }
  };

  $('btnExportJson').onclick = () => {
    const blob = new Blob([JSON.stringify(state.domains, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `domain-monitor-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  // Detail modal
  $('btnCloseDetail').onclick = closeDetailModal;
  $('detailModal').onclick = (e) => {
    if (e.target === $('detailModal')) closeDetailModal();
  };
  $('btnDetailRescan').onclick = async () => {
    if (!state.selectedDomain) return;
    const btn = $('btnDetailRescan');
    btn.disabled = true;
    btn.textContent = '扫描中...';
    try {
      await fetch('/api/refresh', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: state.selectedDomain }),
      });
      await fetchDashboard();
      showToast(`${state.selectedDomain} 扫描完成`);
    } finally {
      btn.disabled = false;
      btn.textContent = '刷新此域名';
    }
  };

  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.onclick = () => {
      document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      state.activeTab = btn.dataset.tab;
      renderDetailModal();
    };
  });

  // Add Domain Modal
  const closeAdd = () => $('addModal').classList.add('hidden');
  $('btnAddDomain').onclick = () => {
    $('addDomainForm').reset();
    $('addFormError').classList.add('hidden');
    $('addModal').classList.remove('hidden');
    $('inputDomain').focus();
  };
  $('btnCloseAdd').onclick = closeAdd;
  $('btnCancelAdd').onclick = closeAdd;
  $('addModal').onclick = (e) => {
    if (e.target === $('addModal')) closeAdd();
  };

  $('addDomainForm').onsubmit = async (e) => {
    e.preventDefault();
    const errEl = $('addFormError');
    errEl.classList.add('hidden');

    const payload = {
      domain: $('inputDomain').value,
      name: $('inputName').value,
      tags: $('inputTags')
        .value.split(/[,，]/)
        .map((s) => s.trim())
        .filter(Boolean),
      notes: $('inputNotes').value,
    };

    const res = await fetch('/api/domains', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const json = await res.json();
    if (!res.ok) {
      errEl.textContent = json.error || '添加失败';
      errEl.classList.remove('hidden');
      return;
    }

    closeAdd();
    await fetchDashboard();
    showToast(`已添加 ${json.domain} 并开始扫描`);
  };

  // Config Editor Modal
  const closeConfig = () => $('configModal').classList.add('hidden');
  $('btnEditConfig').onclick = async () => {
    const res = await fetch('/api/config');
    const cfg = await res.json();
    $('configTextarea').value = cfg.rawText || '';
    $('configTextarea').readOnly = Boolean(cfg.readOnly);
    $('btnFormatConfig').classList.toggle('hidden', Boolean(cfg.readOnly));
    $('btnSaveConfig').classList.toggle('hidden', Boolean(cfg.readOnly));
    if (cfg.readOnly) {
      $('configFormError').textContent =
        '当前运行在 Cloudflare Workers 只读配置模式：请修改仓库根目录 domains.json 并重新执行 npm run deploy（如需在线编辑，请在 wrangler.jsonc 中绑定 DOMAIN_CACHE KV）。';
      $('configFormError').classList.remove('hidden');
    } else {
      $('configFormError').classList.add('hidden');
    }
    $('configModal').classList.remove('hidden');
  };
  $('btnCloseConfig').onclick = closeConfig;
  $('btnCancelConfig').onclick = closeConfig;
  $('configModal').onclick = (e) => {
    if (e.target === $('configModal')) closeConfig();
  };

  $('btnFormatConfig').onclick = () => {
    const errEl = $('configFormError');
    errEl.classList.add('hidden');
    try {
      const parsed = JSON.parse($('configTextarea').value);
      $('configTextarea').value = JSON.stringify(parsed, null, 2);
    } catch (err) {
      errEl.textContent = `JSON 格式错误: ${err.message}`;
      errEl.classList.remove('hidden');
    }
  };

  $('btnSaveConfig').onclick = async () => {
    const errEl = $('configFormError');
    errEl.classList.add('hidden');
    const res = await fetch('/api/config', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rawText: $('configTextarea').value }),
    });
    const json = await res.json();
    if (!res.ok) {
      errEl.textContent = json.error || '保存失败';
      errEl.classList.remove('hidden');
      return;
    }
    closeConfig();
    await fetchDashboard();
    showToast('domains.json 已保存并同步');
  };

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      closeDetailModal();
      closeAdd();
      closeConfig();
    }
  });
}

function initSse() {
  const es = new EventSource('/api/events');
  es.addEventListener('scan_start', (ev) => {
    state.scanState = JSON.parse(ev.data);
    const rtBadge = $('runtimeBadge');
  if (rtBadge) {
    rtBadge.textContent = state.runtime === 'cloudflare' ? 'Cloudflare Workers' : 'Local Node.js';
  }

  $('btnAddDomain').classList.toggle('hidden', state.readOnlyConfig);
  const editLabel = $('editConfigLabel');
  if (editLabel) {
    editLabel.textContent = state.readOnlyConfig ? '查看 domains.json' : '编辑 domains.json';
  }

  updateScanBanner();
  });
  es.addEventListener('scan_progress', (ev) => {
    const data = JSON.parse(ev.data);
    state.scanState.running = true;
    state.scanState.completed = data.completed;
    state.scanState.total = data.total;
    const rtBadge = $('runtimeBadge');
  if (rtBadge) {
    rtBadge.textContent = state.runtime === 'cloudflare' ? 'Cloudflare Workers' : 'Local Node.js';
  }

  $('btnAddDomain').classList.toggle('hidden', state.readOnlyConfig);
  const editLabel = $('editConfigLabel');
  if (editLabel) {
    editLabel.textContent = state.readOnlyConfig ? '查看 domains.json' : '编辑 domains.json';
  }

  updateScanBanner();
    fetchDashboard().catch(() => {});
  });
  es.addEventListener('scan_complete', (ev) => {
    state.scanState = JSON.parse(ev.data);
    const rtBadge = $('runtimeBadge');
  if (rtBadge) {
    rtBadge.textContent = state.runtime === 'cloudflare' ? 'Cloudflare Workers' : 'Local Node.js';
  }

  $('btnAddDomain').classList.toggle('hidden', state.readOnlyConfig);
  const editLabel = $('editConfigLabel');
  if (editLabel) {
    editLabel.textContent = state.readOnlyConfig ? '查看 domains.json' : '编辑 domains.json';
  }

  updateScanBanner();
    fetchDashboard().catch(() => {});
  });
  es.addEventListener('config_updated', () => {
    fetchDashboard().catch(() => {});
  });
}

initEvents();
fetchDashboard();
