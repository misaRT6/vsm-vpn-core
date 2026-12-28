/* VSM Control v2.1 — 3x-ui-grade Edge Console */
const state = {
  tab: 'overview',
  users: [],
  clientFilter: 'all',
  logLevel: '',
  logs: [],
  logPaused: false,
  utlsFP: 'chrome',
  shaperProfile: 'balanced',
  browserProfile: 'chrome133',
  pqPublicKey: '',
  cdnFallbackCount: 0,
  cdnTransport: 'xhttp',
  cdnXHTTPMode: 'packet-up',
  shareUserName: '',
  shareClientJson: null,
  shareQrUri: '',
  shareQrSub: '',
  shareUriLen: 0,
  pollTimer: null,
  // V5: аудит-журнал и роль кластера.
  audit: [],
  auditAction: '',
  clusterRole: 'standalone',
};

const TAB_TITLES = {
  overview: 'Обзор сервера',
  sessions: 'Живые сессии и туннели',
  clients: 'Клиенты и подписки',
  camouflage: 'Camouflage Studio — Универсальная маскировка',
  transport: 'Протокол, Yamux & Anti-DPI тюнинг',
  routing: 'Маршрутизация, SSRF & Outbound ACL',
  logs: 'Живые логи и аудит',
  system: 'TLS-сертификаты, Панель & Бэкап',
};

async function api(path, opts = {}) {
  const res = await fetch(path, {
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts,
  });
  if (res.status === 401 && path !== 'api/login') {
    showLogin();
    throw new Error('Unauthorized');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function toast(msg, type = 'ok') {
  const box = document.getElementById('toast-container');
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = msg;
  box.appendChild(el);
  setTimeout(() => el.remove(), 3400);
}

function fmtBytes(b) {
  if (!b || b <= 0) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0, v = Number(b);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v >= 10 || i === 0 ? 0 : 1)} ${u[i]}`;
}
function fmtSpeed(bps) { return `${fmtBytes(bps)}/s`; }
function fmtUptime(sec) {
  sec = Math.max(0, Math.floor(Number(sec || 0)));
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d}д ${h}ч ${m}м`;
  if (h > 0) return `${h}ч ${m}м`;
  return `${m}м ${sec % 60}с`;
}
function fmtTime(unix) {
  if (!unix) return '—';
  return new Date(unix * 1000).toLocaleTimeString('ru-RU', { hour12: false });
}
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]));
}
async function copyText(txt) {
  try { await navigator.clipboard.writeText(txt); toast('Скопировано в буфер'); }
  catch {
    const ta = document.createElement('textarea'); ta.value = txt; document.body.appendChild(ta);
    ta.select(); document.execCommand('copy'); ta.remove(); toast('Скопировано');
  }
}

/* SVG DONUT GAUGE (3x-ui style) */
function renderDonut(elId, pct, color) {
  const el = document.getElementById(elId);
  if (!el) return;
  const p = Math.max(0, Math.min(100, Math.round(pct || 0)));
  const r = 23, c = 2 * Math.PI * r;
  const off = c - (p / 100) * c;
  el.innerHTML = `
    <svg viewBox="0 0 58 58" width="58" height="58">
      <circle cx="29" cy="29" r="${r}" fill="none" stroke="rgba(255,255,255,0.08)" stroke-width="5"/>
      <circle cx="29" cy="29" r="${r}" fill="none" stroke="${color}" stroke-width="5"
        stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${off.toFixed(1)}"
        stroke-linecap="round" transform="rotate(-90 29 29)"/>
      <text x="29" y="33" text-anchor="middle" fill="currentColor" font-size="11.5" font-family="monospace" font-weight="600">${p}%</text>
    </svg>`;
}

/* AUTH */
function showLogin() {
  if (state.pollTimer) { clearInterval(state.pollTimer); state.pollTimer = null; }
  document.getElementById('app-shell').classList.add('hidden');
  document.getElementById('login-screen').classList.remove('hidden');
}
function showApp() {
  document.getElementById('login-screen').classList.add('hidden');
  document.getElementById('app-shell').classList.remove('hidden');
  loadAllInitial();
  if (!state.pollTimer) {
    state.pollTimer = setInterval(() => {
      loadStats();
      if (state.tab === 'sessions') loadSessions();
      if (state.tab === 'logs' && !state.logPaused) loadLogs();
      if (state.tab === 'overview') loadOverviewLogs();
    }, 2000);
  }
}

document.getElementById('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const errEl = document.getElementById('login-error');
  errEl.classList.add('hidden');
  const totpEl = document.getElementById('login-totp');
  try {
    await api('api/login', {
      method: 'POST',
      body: JSON.stringify({
        username: document.getElementById('login-user').value.trim(),
        password: document.getElementById('login-pass').value,
        totp: (totpEl.value || '').trim(),
      }),
    });
    document.getElementById('login-pass').value = '';
    totpEl.value = '';
    document.getElementById('field-totp').classList.add('hidden');
    showApp();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove('hidden');
    // 2FA включена, но код не передан/неверен — раскрываем поле TOTP.
    if (/totp/i.test(err.message)) document.getElementById('field-totp').classList.remove('hidden');
  }
});

document.getElementById('btn-logout').addEventListener('click', async () => {
  await api('api/logout', { method: 'POST' }).catch(() => {});
  showLogin();
});

/* NAVIGATION & SEGMENTED CONTROLS */
function switchTab(tab) {
  state.tab = tab;
  document.querySelectorAll('.nav-item').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.toggle('active', p.id === `tab-${tab}`));
  document.getElementById('page-title').textContent = TAB_TITLES[tab] || tab;
  if (tab === 'sessions') loadSessions();
  if (tab === 'clients') loadUsers();
  if (tab === 'camouflage') loadCamouflage();
  if (tab === 'transport') loadTransport();
  if (tab === 'routing') loadSettings();
  if (tab === 'logs') { loadLogs(); loadAudit(); }
  if (tab === 'system') { loadSettings(); loadTLSInfo(); }
}

document.querySelectorAll('.nav-item').forEach(b => b.addEventListener('click', () => switchTab(b.dataset.tab)));

function bindSeg(containerId, cb) {
  const el = document.getElementById(containerId);
  if (!el) return;
  el.querySelectorAll('.seg-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      el.querySelectorAll('.seg-btn').forEach(x => x.classList.remove('active'));
      btn.classList.add('active');
      cb(btn.dataset.val);
    });
  });
}
bindSeg('client-filter-seg', val => { state.clientFilter = val; renderUsers(); });
bindSeg('log-level-seg', val => { state.logLevel = val; loadLogs(); });
bindSeg('audit-action-seg', val => { state.auditAction = val; renderAudit(); });
function browserToUtls(prof) {
  if (prof === 'firefox135') return 'firefox';
  if (prof === 'safari18') return 'safari';
  if (prof === 'random') return 'random';
  return 'chrome';
}
function setBrowserProfileUI(prof) {
  state.browserProfile = prof || 'chrome133';
  state.utlsFP = browserToUtls(state.browserProfile);
  document.querySelectorAll('#cd-profile-seg .seg-btn').forEach(b => b.classList.toggle('active', b.dataset.val === state.browserProfile));
  const badge = document.getElementById('v5-profile-badge');
  if (badge) badge.textContent = state.browserProfile;
  updateCamoPipeline();
}
function setShaperUI(prof) {
  state.shaperProfile = prof || 'balanced';
  document.querySelectorAll('#shaper-seg .seg-btn').forEach(b => b.classList.toggle('active', b.dataset.val === state.shaperProfile));
}

bindSeg('shaper-seg', val => { state.shaperProfile = val; });
// V5: браузерный профиль автоматически синхронизирует и legacy utlsFingerprint.
bindSeg('cd-profile-seg', val => setBrowserProfileUI(val));
bindSeg('cluster-role-seg', val => { state.clusterRole = val; });
bindSeg('qr-mode-seg', val => setShareQRMode(val));
bindSeg('cd-transport-seg', val => {
  const pair = transportPairOf(val);
  state.cdnTransport = pair.transport;
  state.cdnXHTTPMode = pair.xhttpMode;
  setCdnModeUI(val);
});
bindSeg('camo-strat-seg', val => {
  document.getElementById('camo-strategy').value = val;
  updateCamoPipeline();
});

function selectCamoMode(mode) {
  document.getElementById('camo-mode').value = mode;
  document.querySelectorAll('#camo-mode-cards .mode-card').forEach(c => {
    c.classList.toggle('active', c.dataset.mode === mode);
  });
  updateCamoPipeline();
}

async function quickSetupStreaming() {
  try {
    await api('api/camouflage', {
      method: 'PUT',
      body: JSON.stringify({
        relayUpstream: 'http://127.0.0.1:3000',
        wsPathPrefix: '/live/chat/',
        profile: {
          mode: 'streaming',
          selectionStrategy: 'random',
          wsPath: '/live/chat/{channel}',
          landingPages: [{ path: '/', weight: 1, fetchAssets: true }],
          acceptLanguage: 'ru-RU,ru;q=0.9,en-US;q=0.8',
        },
      }),
    });
    toast('Профиль Стриминг / HLS (/live/chat/{channel}) применён в 1 клик!');
    await Promise.all([loadStats(), loadCamouflage()]);
  } catch (err) { toast(err.message, 'err'); }
}

/* Пресет «Макс. стелс (ТСПУ)»: packet-up + Random браузер + stealth-шейпер + ECH + H3 Decoy + Chaff. */
function applyOptimalDPI() {
  const pair = transportPairOf('packet-up');
  state.cdnTransport = pair.transport;
  state.cdnXHTTPMode = pair.xhttpMode;
  setCdnModeUI('packet-up');
  document.getElementById('cd-pd-max').value = 55;
  setBrowserProfileUI('random');
  setShaperUI('stealth');
  document.getElementById('cd-ech-en').checked = true;
  document.getElementById('cd-h3-en').checked = true;
  document.getElementById('cd-chaff-en').checked = true;
  document.getElementById('cd-mtu-hint').value = 1380;
  document.getElementById('cd-pool').value = 4; document.getElementById('lbl-pool').textContent = '4';
  document.getElementById('cd-rot').value = 45; document.getElementById('lbl-rot').textContent = '45';
  document.getElementById('cd-doh').value = 'https://1.1.1.1/dns-query';
  document.getElementById('cd-frag-en').checked = true;
  document.getElementById('cd-frag-lmin').value = 120;
  document.getElementById('cd-frag-lmax').value = 220;
  document.getElementById('cd-frag-imin').value = 4;
  document.getElementById('cd-frag-imax').value = 12;
  document.getElementById('cd-eco-en').checked = true;
  document.getElementById('cd-eco-min').value = 35;
  document.getElementById('cd-eco-max').value = 95;
  document.getElementById('cd-eco-pct').value = 3.0; document.getElementById('lbl-eco-pct').textContent = '3.0%';
  toast('Пресет «Макс. стелс (ТСПУ)» выставлен — нажмите «Сохранить (Hot-Reload)»');
}

/* Пресет «Прямой VPS (скорость)»: stream-one + Chrome 133 + shaper off + TLS-фрагментация. */
function applyVPSFastPreset() {
  const pair = transportPairOf('stream-one');
  state.cdnTransport = pair.transport;
  state.cdnXHTTPMode = pair.xhttpMode;
  setCdnModeUI('stream-one');
  setBrowserProfileUI('chrome133');
  setShaperUI('off');
  document.getElementById('cd-ech-en').checked = false;
  document.getElementById('cd-h3-en').checked = false;
  document.getElementById('cd-chaff-en').checked = false;
  document.getElementById('cd-mtu-hint').value = 1420;
  document.getElementById('cd-pool').value = 4; document.getElementById('lbl-pool').textContent = '4';
  document.getElementById('cd-rot').value = 60; document.getElementById('lbl-rot').textContent = '60';
  document.getElementById('cd-frag-en').checked = true;
  document.getElementById('cd-frag-lmin').value = 120;
  document.getElementById('cd-frag-lmax').value = 220;
  document.getElementById('cd-frag-imin').value = 2;
  document.getElementById('cd-frag-imax').value = 6;
  document.getElementById('cd-eco-en').checked = true;
  toast('Пресет «Прямой VPS (скорость)» выставлен — нажмите «Сохранить (Hot-Reload)»');
}

/* Пресет «Через CDN (РФ)»: packet-up + ротация GET 45–55 c + Chrome 133 + balanced + TLS-фрагментация.
   Готов под буферизирующие CDN: Яндекс CDN / Gcore, TurboFlair, CDNvideo, cdnnow!. */
function applyCDNRFPreset() {
  const pair = transportPairOf('packet-up');
  state.cdnTransport = pair.transport;
  state.cdnXHTTPMode = pair.xhttpMode;
  setCdnModeUI('packet-up');
  document.getElementById('cd-pd-max').value = 55;
  setBrowserProfileUI('chrome133');
  setShaperUI('balanced');
  document.getElementById('cd-ech-en').checked = false;
  document.getElementById('cd-h3-en').checked = false;
  document.getElementById('cd-chaff-en').checked = true;
  document.getElementById('cd-mtu-hint').value = 1380;
  document.getElementById('cd-frag-en').checked = true;
  document.getElementById('cd-frag-lmin').value = 120;
  document.getElementById('cd-frag-lmax').value = 220;
  document.getElementById('cd-frag-imin').value = 1;
  document.getElementById('cd-frag-imax').value = 3;
  document.getElementById('cd-eco-en').checked = true;
  toast('Пресет «Через CDN (РФ)» выставлен — при желании добавьте резервные CDN и нажмите «Сохранить»');
}

async function loadAllInitial() {
  try {
    const me = await api('api/me');
    document.getElementById('cred-user').value = me.username || 'admin';
  } catch {}
  await Promise.all([loadStats(), loadUsers(), loadOverviewLogs(), loadCamouflage(), loadTransport(), loadSettings(), loadTLSInfo()]);
}

/* OVERVIEW */
async function loadStats() {
  try {
    const { telemetry: t, system: s } = await api('api/stats');
    document.getElementById('top-up').textContent = fmtSpeed(t.currentUpBps);
    document.getElementById('top-dn').textContent = fmtSpeed(t.currentDnBps);
    document.getElementById('side-uptime').textContent = fmtUptime(t.uptimeSec);
    document.getElementById('nav-users-count').textContent = s.totalUsers;
    document.getElementById('nav-sess-count').textContent = t.activeSessions;
    document.getElementById('topbar-meta').textContent = `Decoy: ${s.decoyTarget} • WS: ${s.wsPathPrefix} • Mode: ${s.camoMode.toUpperCase()}`;

    const memPct = s.memSysMB > 0 ? (s.memAllocMB / Math.max(s.memSysMB, 32)) * 100 : 10;
    renderDonut('g-mem', memPct, '#3b82f6');
    document.getElementById('gv-mem').textContent = `${s.memAllocMB.toFixed(1)} MB`;
    document.getElementById('gs-mem').textContent = `Sys: ${s.memSysMB.toFixed(0)} MB • ${s.goroutines} goroutines`;

    const sessPct = Math.min(100, t.activeSessions * 10);
    renderDonut('g-sess', sessPct, '#10b981');
    document.getElementById('gv-sess').textContent = `${t.activeSessions} / ${t.activeStreams}`;
    document.getElementById('gs-sess').textContent = `Клиентов: ${s.enabledUsers} из ${s.totalUsers}`;

    const totHS = t.handshakesOk + t.handshakesFail;
    const authPct = totHS > 0 ? (t.handshakesOk / totHS) * 100 : 100;
    renderDonut('g-auth', authPct, authPct >= 80 ? '#10b981' : '#f59e0b');
    document.getElementById('gv-auth').textContent = `${Math.round(authPct)}%`;
    document.getElementById('gs-auth').textContent = `OK: ${t.handshakesOk} • Проб отбито: ${t.probesBlocked}`;

    const noncePct = (t.nonceCacheSize / 65536) * 100;
    renderDonut('g-nonce', noncePct, '#8b5cf6');
    document.getElementById('gv-nonce').textContent = `${t.nonceCacheSize}`;
    document.getElementById('gs-nonce').textContent = `Decoy-хитов: ${t.decoyHits}`;

    // V4-телеметрия: PQ, Re-Keys, UDP NAT, Probes, Multi-CDN.
    const v4 = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
    const pqTot = (t.handshakesPq || 0) + (t.handshakesClassic || 0) + (t.handshakesFail || 0);
    const pqPct = pqTot > 0 ? ((t.handshakesPq || 0) / pqTot) * 100 : 0;
    renderDonut('g-pq', pqPct, '#a855f7');
    v4('gv-pq', `${t.handshakesPq || 0}`);
    v4('gs-pq', `Classic: ${t.handshakesClassic || 0} • Replay: ${t.handshakesReplay || 0}`);
    renderDonut('g-rekey', Math.min(100, (t.rekeysTotal || 0) % 100), '#22d3ee');
    v4('gv-rekey', `${t.rekeysTotal || 0}`);
    v4('gs-rekey', t.rekeysTotal > 0 ? 'Ротаций AEAD-ключей' : 'Ротаций ещё не было');
    renderDonut('g-nat', Math.min(100, (t.udpNatBindings || 0) / 10), '#f59e0b');
    v4('gv-nat', `${t.udpNatBindings || 0}`);
    v4('gs-nat', 'Full-Cone привязок (UDP-over-VSM)');
    renderDonut('g-probes', Math.min(100, (t.probesBlocked || 0) % 100), '#ef4444');
    v4('gv-probes', `${t.probesBlocked || 0}`);
    v4('gs-probes', `SSRF-блокировок: ${t.ssrfBlocked || 0}`);
    const cdnCount = state.cdnFallbackCount || 0;
    renderDonut('g-cdn', cdnCount > 0 ? 100 : 10, cdnCount > 0 ? '#10b981' : '#64748b');
    v4('gv-cdn', cdnCount > 0 ? `1+${cdnCount}` : '1');
    v4('gs-cdn', cdnCount > 0 ? `Резервных CDN: ${cdnCount} • failover ok` : 'Резервных CDN: 0');

    document.getElementById('ov-total-traffic').textContent = fmtBytes(t.totalUpBytes + t.totalDnBytes);
    document.getElementById('ov-dn-tot').textContent = fmtBytes(t.totalDnBytes);
    document.getElementById('ov-up-tot').textContent = fmtBytes(t.totalUpBytes);

    const kv = [
      ['Аптайм', fmtUptime(t.uptimeSec)],
      ['Платформа', `${s.os}/${s.arch} (${s.cpuCores} CPU)`],
      ['Отпечаток TLS', `uTLS ${state.utlsFP} (GREASE + ALPN)`],
      ['Сайт-приманка', s.decoyTarget],
      ['Путь туннеля', s.wsPathPrefix],
      ['Режим маскировки', s.camoMode],
    ];
    document.getElementById('sys-kv').innerHTML = kv.map(([k, v]) =>
      `<div class="spec-row"><dt>${esc(k)}</dt><dd class="mono">${esc(v)}</dd></div>`
    ).join('');

    // Обновляем галочки шагов быстрой настройки
    const s1 = document.getElementById('st-1');
    const s2 = document.getElementById('st-2');
    const s3 = document.getElementById('st-3');
    if (s1 && s.decoyTarget) { s1.textContent = '✓'; s1.classList.add('done'); document.getElementById('st-1-desc').textContent = `${s.decoyTarget} (${s.camoMode})`; }
    if (s2 && s.totalUsers > 0) { s2.textContent = '✓'; s2.classList.add('done'); document.getElementById('st-2-desc').textContent = `Создано клиентов: ${s.totalUsers}`; }
    if (s3 && t.handshakesOk > 0) { s3.textContent = '✓'; s3.classList.add('done'); }

    renderChart(t.history || []);
  } catch {}
}

function renderChart(points) {
  const svg = document.getElementById('traffic-chart');
  const W = 720, H = 220, padT = 22, padB = 14;
  const maxVal = Math.max(1024, ...points.flatMap(p => [p.dnBps || 0, p.upBps || 0]));
  const grid = [0, 0.33, 0.66, 1].map(f => {
    const y = padT + (H - padT - padB) * f;
    const val = fmtSpeed(maxVal * (1 - f));
    return `<line x1="0" y1="${y}" x2="${W}" y2="${y}" stroke="rgba(255,255,255,0.06)" stroke-width="1"/>
            <text x="8" y="${y - 4}" fill="#64748b" font-size="10.5" font-family="monospace">${esc(val)}</text>`;
  }).join('');

  const build = (key) => {
    if (points.length < 2) return '';
    return points.map((p, i) => {
      const x = (i / (points.length - 1)) * W;
      const y = H - padB - ((p[key] || 0) / maxVal) * (H - padT - padB);
      return `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`;
    }).join(' ');
  };
  const dn = build('dnBps'), up = build('upBps');
  svg.innerHTML = `
    <defs>
      <linearGradient id="gDn" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#3b82f6" stop-opacity="0.28"/><stop offset="100%" stop-color="#3b82f6" stop-opacity="0"/></linearGradient>
      <linearGradient id="gUp" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#10b981" stop-opacity="0.2"/><stop offset="100%" stop-color="#10b981" stop-opacity="0"/></linearGradient>
    </defs>
    ${grid}
    ${dn ? `<path d="${dn} L${W},${H - padB} L0,${H - padB} Z" fill="url(#gDn)"/>` : ''}
    ${up ? `<path d="${up} L${W},${H - padB} L0,${H - padB} Z" fill="url(#gUp)"/>` : ''}
    ${dn ? `<path d="${dn}" fill="none" stroke="#3b82f6" stroke-width="2"/>` : ''}
    ${up ? `<path d="${up}" fill="none" stroke="#10b981" stroke-width="1.8"/>` : ''}
  `;
}

async function loadOverviewLogs() {
  try {
    const { logs } = await api('api/logs');
    const rows = (logs || []).slice(0, 7);
    document.getElementById('overview-logs-body').innerHTML = rows.length
      ? rows.map(renderLogRow).join('')
      : `<tr><td colspan="6" class="sub">Событий пока нет</td></tr>`;
  } catch {}
}

/* LIVE SESSIONS */
async function loadSessions() {
  try {
    const { sessions } = await api('api/sessions');
    const now = Math.floor(Date.now() / 1000);
    const tbody = document.getElementById('sessions-tbody');
    if (!sessions || !sessions.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="sub">Сейчас нет активных VPN-сессий</td></tr>`;
      return;
    }
    tbody.innerHTML = sessions.map(s => `
      <tr>
        <td class="mono">${esc(s.id)}</td>
        <td><strong>${esc(s.user)}</strong></td>
        <td class="mono">${esc(s.ip)}</td>
        <td class="mono">${fmtUptime(now - s.connectedAt)}</td>
        <td class="mono"><span class="tag info">${s.streams}</span></td>
        <td class="mono">↑ ${fmtBytes(s.bytesUp)} • ↓ ${fmtBytes(s.bytesDown)}</td>
        <td class="right"><button class="btn btn-danger btn-sm" data-act="kick-session" data-val="${esc(s.id)}">Отключить</button></td>
      </tr>
    `).join('');
  } catch {}
}

async function kickSession(id) {
  try {
    await api(`api/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' });
    toast(`Сессия ${id} отключена`);
    loadSessions();
    loadStats();
  } catch (err) { toast(err.message, 'err'); }
}

/* CLIENTS */
async function loadUsers() {
  try {
    const { users } = await api('api/users');
    state.users = users || [];
    document.getElementById('nav-users-count').textContent = state.users.length;
    renderUsers();
  } catch (err) { toast(err.message, 'err'); }
}
document.getElementById('client-search').addEventListener('input', renderUsers);

function renderUsers() {
  const q = document.getElementById('client-search').value.trim().toLowerCase();
  const flt = state.clientFilter;
  const nowSec = Math.floor(Date.now() / 1000);

  const filtered = state.users.filter(u => {
    const en = u.enabled !== false;
    if (flt === 'enabled' && !en) return false;
    if (flt === 'disabled' && en) return false;
    if (flt === 'online' && !(u.activeSessions > 0)) return false;
    if (q && !`${u.name} ${u.note || ''} ${u.lastIp || ''}`.toLowerCase().includes(q)) return false;
    return true;
  });

  const tbody = document.getElementById('clients-tbody');
  if (!filtered.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="sub">Клиенты не найдены</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered.map(u => {
    const en = u.enabled !== false;
    const used = (u.bytesUp || 0) + (u.bytesDown || 0);
    const lim = u.traffic_limit_bytes || 0;
    const pct = lim > 0 ? Math.min(100, Math.round((used / lim) * 100)) : 0;
    const cls = pct >= 95 ? 'err' : pct >= 75 ? 'warn' : '';

    let exp = `<span class="tag ok">∞</span>`;
    if (u.expires_at > 0) {
      const d = Math.ceil((u.expires_at - nowSec) / 86400);
      exp = d <= 0 ? `<span class="tag sec">Истёк</span>` : d <= 5 ? `<span class="tag warn">${d}д</span>` : `<span class="tag info">${d}д</span>`;
    }
    const maxS = u.max_sessions > 0 ? `/${u.max_sessions}` : '';
    const sess = u.activeSessions > 0
      ? `<span class="tag ok">${u.activeSessions}${maxS} online</span>`
      : `<span class="mono sub">0${maxS}</span>`;

    return `
      <tr>
        <td><label class="switch"><input type="checkbox" ${en ? 'checked' : ''} onchange="toggleUser('${esc(u.name)}', this.checked)"><span class="slider"></span></label></td>
        <td><strong>${esc(u.name)}</strong>${u.note ? `<div class="sub">${esc(u.note)}</div>` : ''}</td>
        <td>${sess}</td>
        <td>
          <div class="mono">${fmtBytes(used)} ${lim > 0 ? `/ ${fmtBytes(lim)}` : '<span class="sub">/ ∞</span>'}</div>
          ${lim > 0 ? `<div class="bar-meter"><div class="bar-fill ${cls}" style="width:${pct}%"></div></div>` : ''}
        </td>
        <td>${exp}</td>
        <td class="mono sub">${esc(u.lastIp || '—')}<div>${fmtTime(u.lastSeen)}</div></td>
        <td class="right">
          <div class="btn-row" style="justify-content:flex-end">
            <button class="btn btn-primary btn-sm" data-act="share" data-val="${esc(u.name)}">QR / Конфиг</button>
            <button class="btn btn-secondary btn-sm" data-act="edit-user" data-val="${esc(u.name)}">Изм.</button>
            <button class="btn btn-ghost btn-sm" data-act="reset-traffic" data-val="${esc(u.name)}">Сброс</button>
            <button class="btn btn-danger btn-sm" data-act="delete-user" data-val="${esc(u.name)}">✕</button>
          </div>
        </td>
      </tr>`;
  }).join('');
}

function openUserDrawer(name = '') {
  const u = name ? state.users.find(x => x.name === name) : null;
  document.getElementById('user-drawer-title').textContent = u ? `Редактировать: ${u.name}` : 'Новый VPN-клиент';
  document.getElementById('u-orig-name').value = u ? u.name : '';
  document.getElementById('u-name').value = u ? u.name : '';
  document.getElementById('u-name').readOnly = !!u;
  document.getElementById('u-psk').value = u ? u.psk : '';
  document.getElementById('u-limit-gb').value = u && u.traffic_limit_bytes ? (u.traffic_limit_bytes / (1024**3)).toFixed(1) : 0;
  document.getElementById('u-max-sess').value = u ? (u.max_sessions || 0) : 0;
  document.getElementById('u-note').value = u ? (u.note || '') : '';
  document.getElementById('u-enabled').checked = u ? (u.enabled !== false) : true;
  document.getElementById('u-expire').value = (u && u.expires_at > 0) ? new Date(u.expires_at * 1000).toISOString().slice(0, 10) : '';
  // V5: блок устройств (HWID) виден только у существующих клиентов.
  const devBlock = document.getElementById('u-devices-block');
  if (devBlock) {
    devBlock.style.display = u ? '' : 'none';
    if (u) loadDevices(u.name);
  }
  document.getElementById('user-drawer').classList.remove('hidden');
}

// currentDrawerUserName — имя клиента из открытого drawer'а (действия по устройствам).
function currentDrawerUserName() {
  return document.getElementById('u-orig-name').value;
}

// loadDevices — список привязанных HWID (карточка клиента).
async function loadDevices(name) {
  const listEl = document.getElementById('u-devices-list');
  if (!listEl) return;
  try {
    const { devices } = await api(`api/users/${encodeURIComponent(name)}/devices`);
    listEl.textContent = (devices && devices.length) ? devices.map(h => `• ${h}`).join('\n') : '— (нет привязок или лимит выключен)';
  } catch (err) { listEl.textContent = `— (${err.message})`; }
}

// resetDevices — сброс привязок HWID пользователя (POST devices/reset).
async function resetDevices(name) {
  if (!confirm(`Сбросить привязанные устройства клиента ${name}?`)) return;
  try {
    await api(`api/users/${encodeURIComponent(name)}/devices/reset`, { method: 'POST' });
    toast(`Устройства ${name} сброшены`);
    loadDevices(name);
  } catch (err) { toast(err.message, 'err'); }
}

function openBulkModal() { document.getElementById('bulk-modal').classList.remove('hidden'); }
function closeDrawer(id) { document.getElementById(id).classList.add('hidden'); }

function genRandomPSK() {
  const arr = new Uint8Array(32); crypto.getRandomValues(arr);
  document.getElementById('u-psk').value = Array.from(arr, b => b.toString(16).padStart(2, '0')).join('');
}
function setExpireDays(d) {
  document.getElementById('u-expire').value = d ? new Date(Date.now() + d * 86400000).toISOString().slice(0, 10) : '';
}

document.getElementById('user-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const orig = document.getElementById('u-orig-name').value;
  const gb = parseFloat(document.getElementById('u-limit-gb').value) || 0;
  const expStr = document.getElementById('u-expire').value;
  const payload = {
    name: document.getElementById('u-name').value.trim(),
    psk: document.getElementById('u-psk').value.trim(),
    enabled: document.getElementById('u-enabled').checked,
    traffic_limit_bytes: Math.round(gb * 1024**3),
    expires_at: expStr ? Math.floor(new Date(expStr + 'T23:59:59Z').getTime() / 1000) : 0,
    max_sessions: parseInt(document.getElementById('u-max-sess').value, 10) || 0,
    note: document.getElementById('u-note').value.trim(),
  };
  try {
    if (orig) {
      await api(`api/users/${encodeURIComponent(orig)}`, { method: 'PUT', body: JSON.stringify(payload) });
      toast(`Клиент ${orig} обновлён`);
    } else {
      await api('api/users', { method: 'POST', body: JSON.stringify(payload) });
      toast(`Клиент ${payload.name} создан`);
    }
    closeDrawer('user-drawer');
    loadUsers();
  } catch (err) { toast(err.message, 'err'); }
});

document.getElementById('bulk-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const days = parseInt(document.getElementById('b-days').value, 10) || 0;
  const gb = parseFloat(document.getElementById('b-gb').value) || 0;
  try {
    const res = await api('api/users/bulk', {
      method: 'POST',
      body: JSON.stringify({
        prefix: document.getElementById('b-prefix').value.trim(),
        count: parseInt(document.getElementById('b-count').value, 10) || 5,
        traffic_limit_bytes: Math.round(gb * 1024**3),
        max_sessions: parseInt(document.getElementById('b-sess').value, 10) || 0,
        expires_at: days > 0 ? Math.floor(Date.now() / 1000) + days * 86400 : 0,
        note: document.getElementById('b-note').value.trim(),
      }),
    });
    toast(`Создано клиентов: ${res.created}`);
    closeDrawer('bulk-modal');
    loadUsers();
  } catch (err) { toast(err.message, 'err'); }
});

async function toggleUser(name, enabled) {
  const u = state.users.find(x => x.name === name);
  if (!u) return;
  try {
    await api(`api/users/${encodeURIComponent(name)}`, { method: 'PUT', body: JSON.stringify({ ...u, enabled }) });
    toast(enabled ? `${name}: включён` : `${name}: отключён`);
    loadUsers();
  } catch (err) { toast(err.message, 'err'); }
}
async function resetTraffic(name) {
  if (!confirm(`Сбросить трафик клиента ${name}?`)) return;
  try { await api(`api/users/${encodeURIComponent(name)}/reset`, { method: 'POST' }); toast('Трафик сброшен'); loadUsers(); }
  catch (err) { toast(err.message, 'err'); }
}
async function resetAllTraffic() {
  if (!confirm('Сбросить счётчики трафика ВСЕМ клиентам?')) return;
  try { await api('api/users/reset-all', { method: 'POST' }); toast('Трафик сброшен для всех'); loadUsers(); }
  catch (err) { toast(err.message, 'err'); }
}
async function exportAllURIs() {
  try {
    const res = await api('api/users/export-uris');
    if (!res.uris) return toast('Нет активных клиентов', 'err');
    await copyText(res.uris);
    toast(`Скопировано ${res.count} ссылок vsm://`);
  } catch (err) { toast(err.message, 'err'); }
}
async function deleteUser(name) {
  if (!confirm(`Удалить клиента ${name}?`)) return;
  try { await api(`api/users/${encodeURIComponent(name)}`, { method: 'DELETE' }); toast(`Удалён: ${name}`); loadUsers(); }
  catch (err) { toast(err.message, 'err'); }
}

function setShareQRMode(mode) {
  document.querySelectorAll('#qr-mode-seg .seg-btn').forEach(b => b.classList.toggle('active', b.dataset.val === mode));
  const img = document.getElementById('qr-img');
  const title = document.getElementById('qr-title');
  const desc = document.getElementById('qr-desc');
  if (mode === 'sub' && state.shareQrSub) {
    img.src = state.shareQrSub;
    title.textContent = 'QR подписки (/sub/) — сканируется мгновенно';
    desc.textContent = state.shareUriLen > 500
      ? 'Включён PQ (ML-KEM-768, ~1900 байт) — в QR зашита короткая ссылка подписки. Приложение само подтянет полный конфиг с PQ.'
      : 'Короткая ссылка подписки с автообновлением настроек.';
  } else {
    img.src = state.shareQrUri || '';
    title.textContent = 'QR прямой ссылки vsm://';
    desc.textContent = state.shareUriLen > 500
      ? 'Внимание: с включённым PQ ссылка очень длинная (~1900 байт) — для быстрого сканирования камерой лучше используй «QR подписки».'
      : 'Прямая ссылка vsm:// со всеми параметрами V5.';
  }
}

async function openShareDrawer(name) {
  try {
    const data = await api(`api/users/${encodeURIComponent(name)}/config`);
    state.shareUserName = name;
    state.shareClientJson = data.clientJson;
    state.shareQrUri = data.qrDataUrl || '';
    state.shareQrSub = data.qrSubDataUrl || '';
    state.shareUriLen = (data.vsmUri || '').length;
    document.getElementById('share-drawer-title').textContent = `Конфиг: ${name}`;
    document.getElementById('share-uri').value = data.vsmUri;
    document.getElementById('share-sub').value = data.subUrl || `${location.origin}${data.subPath}`;
    document.getElementById('share-json').value = JSON.stringify(data.clientJson, null, 2);
    // Если ссылка длинная (включён PQ 1580 байт), по умолчанию показываем короткий QR подписки.
    setShareQRMode(state.shareUriLen > 500 && state.shareQrSub ? 'sub' : 'uri');
    renderShareV5Params(data.vsmUri, data.clientJson || {});
    document.getElementById('share-drawer').classList.remove('hidden');
  } catch (err) { toast(err.message, 'err'); }
}

// renderShareV5Params — чипы активных стелс-опций V5 в экспортированной
// ссылке/конфиге: пустая опция = выключена (совместимость с v2–v4).
function renderShareV5Params(vsmUri, cj) {
  const el = document.getElementById('share-v5-params');
  if (!el) return;
  const chips = [];
  // Разбираем query надёжно: всё после первого '?'.
  const qi = vsmUri.indexOf('?');
  if (qi >= 0) {
    for (const [k, v] of new URLSearchParams(vsmUri.slice(qi + 1))) {
      if (['browserProfile', 'fp', 'host', 'ech', 'mtu', 'h3', 'chaff'].includes(k)) chips.push(`&${k}=${v}`);
    }
  }
  if (cj.browserProfile) chips.push(`profile: ${cj.browserProfile}`);
  if (cj.echEnabled) chips.push('ECH: on');
  if (cj.hostHeader) chips.push(`fronting: ${cj.hostHeader}`);
  if (cj.mtuHint) chips.push(`mtu: ${cj.mtuHint}`);
  if (cj.backgroundChaff) chips.push('chaff: on');
  if (cj.h3Decoy) chips.push('H3 decoy: on');
  el.innerHTML = chips.length
    ? chips.map(c => `<span class="chip-btn mono">${esc(c)}</span>`).join('')
    : '<span class="sub">— (все опции V5 выключены)</span>';
}

function downloadClientJSON() {
  if (!state.shareClientJson) return;
  const blob = new Blob([JSON.stringify(state.shareClientJson, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `vsm-client-${state.shareUserName}.json`;
  a.click();
}

/* CAMOUFLAGE STUDIO */
function updateCamoPipeline() {
  const mode = document.getElementById('camo-mode').value || 'auto';
  const strat = document.getElementById('camo-strategy').value || 'random';
  const ws = document.getElementById('camo-wspath').value.trim() || '/ws/events';
  const firstPage = document.querySelector('#camo-pages-tbody .pg-path')?.value || '/';
  const steps = [
    ['TLS Client', `uTLS ${state.utlsFP}`],
    ['Anti-DPI', 'SNI Frag'],
    ['Decoy Visit', `${mode} (${strat})`],
    ['Landing Page', firstPage],
    ['WS Upgrade', ws],
    ['Tunnel', 'X25519 + AEAD'],
  ];
  document.getElementById('camo-pipeline').innerHTML = steps.map(([k, v], i) =>
    `<div class="pipe-node"><span>${esc(k)}</span><b>${esc(v)}</b></div>${i < steps.length - 1 ? '<span class="pipe-arrow">→</span>' : ''}`
  ).join('');
}

async function loadCamouflage() {
  try {
    const data = await api('api/camouflage');
    const p = data.profile || {};
    document.getElementById('camo-upstream').value = data.relayUpstream || '';
    document.getElementById('camo-wspath').value = p.wsPath || data.wsPathPrefix || '/live/chat/';
    selectCamoMode(p.mode || 'streaming');
    const strat = p.selectionStrategy || 'random';
    document.getElementById('camo-strategy').value = strat;
    document.querySelectorAll('#camo-strat-seg .seg-btn').forEach(b => b.classList.toggle('active', b.dataset.val === strat));
    document.getElementById('camo-lang').value = p.acceptLanguage || 'ru-RU,ru;q=0.9,en-US;q=0.8';
    const ml = p.maxAutoLinks || 2, ma = p.maxAssetsPerPage || 3;
    document.getElementById('camo-max-links').value = ml; document.getElementById('lbl-max-links').textContent = ml;
    document.getElementById('camo-max-assets').value = ma; document.getElementById('lbl-max-assets').textContent = ma;
    document.getElementById('camo-assets-text').value = (p.assetPaths || []).join('\n');

    const tbody = document.getElementById('camo-pages-tbody');
    tbody.innerHTML = '';
    const pages = p.landingPages && p.landingPages.length ? p.landingPages : [{ path: '/', weight: 1, delayMinMs: 120, delayMaxMs: 420, fetchAssets: true }];
    pages.forEach(addPageRow);
    updateCamoPipeline();
  } catch (err) { toast(err.message, 'err'); }
}

function addPageRow(pg = {}) {
  const tr = document.createElement('tr');
  tr.innerHTML = `
    <td><input class="input mono pg-path" type="text" value="${esc(pg.path || '/')}" oninput="updateCamoPipeline()"></td>
    <td><input class="input mono pg-weight" type="number" min="1" value="${pg.weight || 1}"></td>
    <td><input class="input mono pg-dmin" type="number" min="0" value="${pg.delayMinMs || 0}"></td>
    <td><input class="input mono pg-dmax" type="number" min="0" value="${pg.delayMaxMs || 0}"></td>
    <td style="text-align:center"><input class="pg-assets" type="checkbox" ${pg.fetchAssets !== false ? 'checked' : ''}></td>
    <td><button class="btn btn-danger btn-sm" data-act="remove-page-row">✕</button></td>`;
  document.getElementById('camo-pages-tbody').appendChild(tr);
  updateCamoPipeline();
}

function applyPreset(name) {
  document.getElementById('camo-pages-tbody').innerHTML = '';
  if (name === 'auto') {
    document.getElementById('camo-mode').value = 'auto';
    selectCamoMode('auto');
    document.getElementById('camo-strategy').value = 'random';
    document.querySelectorAll('#camo-strat-seg .seg-btn').forEach(b => b.classList.toggle('active', b.dataset.val === 'random'));
    document.getElementById('camo-wspath').value = '/ws/events';
    addPageRow({ path: '/', weight: 1, delayMinMs: 120, delayMaxMs: 450, fetchAssets: true });
  } else if (name === 'custom_docs') {
    selectCamoMode('custom');
    document.getElementById('camo-strategy').value = 'weighted';
    document.querySelectorAll('#camo-strat-seg .seg-btn').forEach(b => b.classList.toggle('active', b.dataset.val === 'weighted'));
    document.getElementById('camo-wspath').value = '/api/v2/stream/{item}';
    [{ path: '/', weight: 3, delayMinMs: 120, delayMaxMs: 380, fetchAssets: true },
     { path: '/docs/', weight: 5, delayMinMs: 200, delayMaxMs: 650, fetchAssets: true },
     { path: '/api/reference', weight: 2, delayMinMs: 150, delayMaxMs: 500, fetchAssets: true }].forEach(addPageRow);
  } else if (name === 'custom_news') {
    selectCamoMode('custom');
    document.getElementById('camo-strategy').value = 'random';
    document.querySelectorAll('#camo-strat-seg .seg-btn').forEach(b => b.classList.toggle('active', b.dataset.val === 'random'));
    document.getElementById('camo-wspath').value = '/live/updates/{item}';
    [{ path: '/', weight: 2, delayMinMs: 140, delayMaxMs: 420, fetchAssets: true },
     { path: '/news', weight: 3, delayMinMs: 200, delayMaxMs: 680, fetchAssets: true },
     { path: '/articles', weight: 3, delayMinMs: 220, delayMaxMs: 750, fetchAssets: true }].forEach(addPageRow);
  } else if (name === 'custom_saas') {
    selectCamoMode('custom');
    document.getElementById('camo-strategy').value = 'sequential';
    document.querySelectorAll('#camo-strat-seg .seg-btn').forEach(b => b.classList.toggle('active', b.dataset.val === 'sequential'));
    document.getElementById('camo-wspath').value = '/realtime/socket/{item}';
    [{ path: '/dashboard', weight: 2, delayMinMs: 150, delayMaxMs: 400, fetchAssets: true },
     { path: '/pricing', weight: 1, delayMinMs: 120, delayMaxMs: 350, fetchAssets: true }].forEach(addPageRow);
  } else {
    selectCamoMode('streaming');
    document.getElementById('camo-strategy').value = 'random';
    document.querySelectorAll('#camo-strat-seg .seg-btn').forEach(b => b.classList.toggle('active', b.dataset.val === 'random'));
    document.getElementById('camo-wspath').value = '/live/chat/{channel}';
    addPageRow({ path: '/', weight: 1, fetchAssets: true });
  }
  updateCamoPipeline();
  toast('Пресет загружен — нажмите «Применить (Hot-Reload)»');
}

async function probeDecoySite() {
  const url = document.getElementById('camo-upstream').value.trim();
  if (!url) return toast('Укажите URL сайта-приманки', 'err');
  const btn = document.getElementById('btn-probe');
  btn.disabled = true; btn.textContent = 'Сканирую...';
  try {
    const res = await api('api/camouflage/probe', { method: 'POST', body: JSON.stringify({ targetUrl: url, insecureSkipVerify: true }) });
    document.getElementById('probe-box').classList.remove('hidden');
    document.getElementById('probe-title').textContent = res.title || res.targetUrl;
    document.getElementById('probe-meta').textContent = `HTTP ${res.statusCode} • ${res.latencyMs}ms • ${res.serverHeader || 'server'}`;
    document.getElementById('probe-pages').innerHTML = (res.pages || []).map(p =>
      `<button type="button" class="chip-btn mono" data-act="add-page-path" data-val="${esc(p)}">+ ${esc(p)}</button>`
    ).join('') || '<span class="sub">Ссылки не найдены</span>';
    document.getElementById('probe-assets').innerHTML = (res.assets || []).map(a =>
      `<button type="button" class="chip-btn mono" data-act="add-asset" data-val="${esc(a)}">+ ${esc(a)}</button>`
    ).join('') || '<span class="sub">Ассеты не найдены</span>';
    toast(`Найдено ${(res.pages||[]).length} страниц и ${(res.assets||[]).length} ассетов`);
  } catch (err) { toast(err.message, 'err'); }
  finally { btn.disabled = false; btn.textContent = 'Сканировать сайт'; }
}

function addAssetPath(p) {
  const ta = document.getElementById('camo-assets-text');
  const lines = ta.value.split('\n').map(s => s.trim()).filter(Boolean);
  if (!lines.includes(p)) { lines.push(p); ta.value = lines.join('\n'); toast(`Добавлен ассет: ${p}`); }
}

async function saveCamouflage() {
  const landingPages = Array.from(document.querySelectorAll('#camo-pages-tbody tr')).map(tr => ({
    path: tr.querySelector('.pg-path').value.trim() || '/',
    weight: parseInt(tr.querySelector('.pg-weight').value, 10) || 1,
    delayMinMs: parseInt(tr.querySelector('.pg-dmin').value, 10) || 0,
    delayMaxMs: parseInt(tr.querySelector('.pg-dmax').value, 10) || 0,
    fetchAssets: tr.querySelector('.pg-assets').checked,
  }));
  const assetPaths = document.getElementById('camo-assets-text').value.split('\n').map(s => s.trim()).filter(Boolean);
  const wsPath = document.getElementById('camo-wspath').value.trim() || '/live/chat/';
  try {
    await api('api/camouflage', {
      method: 'PUT',
      body: JSON.stringify({
        relayUpstream: document.getElementById('camo-upstream').value.trim(),
        wsPathPrefix: wsPath,
        profile: {
          mode: document.getElementById('camo-mode').value,
          selectionStrategy: document.getElementById('camo-strategy').value,
          landingPages, assetPaths,
          maxAutoLinks: parseInt(document.getElementById('camo-max-links').value, 10) || 2,
          maxAssetsPerPage: parseInt(document.getElementById('camo-max-assets').value, 10) || 3,
          wsPath, acceptLanguage: document.getElementById('camo-lang').value.trim(),
        },
      }),
    });
    toast('Профиль маскировки применён (Hot-Reload)');
    loadStats();
  } catch (err) { toast(err.message, 'err'); }
}

/* TRANSPORT & ANTI-DPI */
/* Транспорт: сег-контрол (stream-one | packet-up | wss) <-> (transport, xhttpMode).
   Отдельные значения держим в state, чтобы сохранение не теряло поля. */
function cdnModeOf(tr, xm) {
  if (tr === 'ws' || tr === 'websocket') return 'wss';
  return (xm === 'packet-up') ? 'packet-up' : 'stream-one';
}
function transportPairOf(mode) {
  if (mode === 'wss') return { transport: 'ws', xhttpMode: 'stream-one' };
  if (mode === 'packet-up') return { transport: 'xhttp', xhttpMode: 'packet-up' };
  return { transport: 'xhttp', xhttpMode: 'stream-one' };
}
const CDN_MODE_HINTS = {
  'stream-one': 'stream-one — один двунаправленный HTTP/2 POST: быстро на прямом соединении, но буферизирующие CDN могут ломать поток.',
  'packet-up': 'packet-up — серия независимых POST + длинный GET: проходит через буферизирующие CDN (Яндекс CDN, CDNvideo, TurboFlair, cdnnow!, Cloudflare).',
  'wss': 'WSS — резервный транспорт поверх WebSocket: работает там, где нет HTTP/2.',
};
const CDN_MODE_BADGES = { 'stream-one': 'warn', 'packet-up': 'ok', 'wss': 'info' };

function setCdnModeUI(mode) {
  document.querySelectorAll('#cd-transport-seg .seg-btn').forEach(b => b.classList.toggle('active', b.dataset.val === mode));
  document.getElementById('cd-transport-hint').textContent = CDN_MODE_HINTS[mode] || '';
  const badge = document.getElementById('cdn-mode-badge');
  badge.textContent = mode;
  badge.className = 'tag ' + (CDN_MODE_BADGES[mode] || 'info');
}

async function loadTransport() {
  try {
    const { transport: tr, clientDefaults: cd } = await api('api/transport');
    document.getElementById('tr-max-streams').value = tr.maxStreamsPerSession || 512;
    document.getElementById('tr-max-global').value = tr.maxGlobalSessions || 0;
    document.getElementById('tr-ka').value = tr.yamuxKeepAliveSec || 47;
    document.getElementById('tr-win').value = tr.yamuxWindowMb || 4;
    document.getElementById('tr-hs-timeout').value = tr.handshakeTimeoutSec || 15;
    document.getElementById('tr-udp-timeout').value = tr.udpSessionTimeoutSec || 90;

    setCdnModeUI(cdnModeOf(cd.transport, cd.xhttpMode));
    state.cdnTransport = cd.transport || 'xhttp';
    state.cdnXHTTPMode = cd.xhttpMode || 'packet-up';
    document.getElementById('cd-fallback').value = (cd.fallbackBaseUrls || []).join(', ');
    document.getElementById('cd-pd-max').value = cd.packetDownlinkMaxSec || tr.packetDownlinkMaxSec || 55;

    setBrowserProfileUI(cd.browserProfile || 'chrome133');
    setShaperUI(cd.shaperProfile || 'balanced');
    document.getElementById('cd-ech-en').checked = !!cd.echEnabled;
    document.getElementById('cd-h3-en').checked = !!cd.h3Decoy;
    document.getElementById('cd-host-header').value = cd.hostHeader || '';
    document.getElementById('cd-mtu-hint').value = cd.mtuHint || 1380;
    document.getElementById('cd-chaff-en').checked = !!cd.backgroundChaff;
    const presetEl = document.getElementById('cd-preset-file');
    if (presetEl) presetEl.value = cd.camouflagePresetFile || '';
    state.pqPublicKey = cd.pqPublicKey || '';
    state.cdnFallbackCount = (cd.fallbackBaseUrls || []).length;
    const pqEn = document.getElementById('cd-pq-en');
    if (pqEn) pqEn.checked = !!state.pqPublicKey;
    const pqView = document.getElementById('pq-pub-view');
    if (pqView) pqView.value = state.pqPublicKey;
    document.getElementById('cd-pool').value = cd.poolSize || 4; document.getElementById('lbl-pool').textContent = cd.poolSize || 4;
    document.getElementById('cd-rot').value = cd.rotationMinutes || 45; document.getElementById('lbl-rot').textContent = cd.rotationMinutes || 45;
    document.getElementById('cd-doh').value = cd.dohServer || 'https://1.1.1.1/dns-query';
    document.getElementById('cd-edge-ip').value = cd.edgeIp || '';

    const f = cd.tlsFragment || {};
    document.getElementById('cd-frag-en').checked = !!f.enabled;
    document.getElementById('cd-frag-lmin').value = f.lengthMin || 120;
    document.getElementById('cd-frag-lmax').value = f.lengthMax || 220;
    document.getElementById('cd-frag-imin').value = f.intervalMinMs || 4;
    document.getElementById('cd-frag-imax').value = f.intervalMaxMs || 12;

    const e = cd.ecoCache || {};
    document.getElementById('cd-eco-en').checked = !!e.enabled;
    document.getElementById('cd-eco-min').value = e.minIntervalSec || 35;
    document.getElementById('cd-eco-max').value = e.maxIntervalSec || 95;
    const pct = e.maxRatioPct || 3.0;
    document.getElementById('cd-eco-pct').value = pct; document.getElementById('lbl-eco-pct').textContent = Number(pct).toFixed(1) + '%';
    updateCamoPipeline();
  } catch {}
}

async function saveTransport() {
  const pdMax = parseInt(document.getElementById('cd-pd-max').value, 10) || 55;
  try {
    await api('api/transport', {
      method: 'PUT',
      body: JSON.stringify({
        transport: {
          maxStreamsPerSession: parseInt(document.getElementById('tr-max-streams').value, 10) || 512,
          maxGlobalSessions: parseInt(document.getElementById('tr-max-global').value, 10) || 0,
          yamuxKeepAliveSec: parseInt(document.getElementById('tr-ka').value, 10) || 47,
          yamuxWindowMb: parseInt(document.getElementById('tr-win').value, 10) || 4,
          handshakeTimeoutSec: parseInt(document.getElementById('tr-hs-timeout').value, 10) || 15,
          udpSessionTimeoutSec: parseInt(document.getElementById('tr-udp-timeout').value, 10) || 90,
          packetDownlinkMaxSec: pdMax,
        },
        clientDefaults: {
          utlsFingerprint: browserToUtls(state.browserProfile || 'chrome133'),
          shaperProfile: state.shaperProfile || 'balanced',
          // V5: стелс-слой (профиль фиксируется клиентом на сессию).
          browserProfile: state.browserProfile || 'chrome133',
          echEnabled: document.getElementById('cd-ech-en').checked,
          h3Decoy: document.getElementById('cd-h3-en').checked,
          hostHeader: document.getElementById('cd-host-header').value.trim(),
          mtuHint: parseInt(document.getElementById('cd-mtu-hint').value, 10) || 1380,
          backgroundChaff: document.getElementById('cd-chaff-en').checked,
          camouflagePresetFile: (document.getElementById('cd-preset-file')?.value || '').trim(),
          pqPublicKey: document.getElementById('cd-pq-en') && document.getElementById('cd-pq-en').checked ? (state.pqPublicKey || '') : '',
          transport: state.cdnTransport || 'xhttp',
          xhttpMode: state.cdnXHTTPMode || 'packet-up',
          fallbackBaseUrls: document.getElementById('cd-fallback').value.split(',').map(s => s.trim()).filter(Boolean),
          packetDownlinkMaxSec: pdMax,
          poolSize: parseInt(document.getElementById('cd-pool').value, 10) || 4,
          rotationMinutes: parseInt(document.getElementById('cd-rot').value, 10) || 45,
          dohServer: document.getElementById('cd-doh').value.trim(),
          edgeIp: document.getElementById('cd-edge-ip').value.trim(),
          tlsFragment: {
            enabled: document.getElementById('cd-frag-en').checked,
            lengthMin: parseInt(document.getElementById('cd-frag-lmin').value, 10) || 120,
            lengthMax: parseInt(document.getElementById('cd-frag-lmax').value, 10) || 220,
            intervalMinMs: parseInt(document.getElementById('cd-frag-imin').value, 10) || 4,
            intervalMaxMs: parseInt(document.getElementById('cd-frag-imax').value, 10) || 12,
          },
          ecoCache: {
            enabled: document.getElementById('cd-eco-en').checked,
            minIntervalSec: parseInt(document.getElementById('cd-eco-min').value, 10) || 35,
            maxIntervalSec: parseInt(document.getElementById('cd-eco-max').value, 10) || 95,
            maxRatioPct: parseFloat(document.getElementById('cd-eco-pct').value) || 3.0,
          },
        },
      }),
    });
    toast('Параметры протокола и Anti-DPI применены (Hot-Reload)');
  } catch (err) { toast(err.message, 'err'); }
}

/* ROUTING & ACL & TLS */

// generatePQKeys — ротация гибридных PQ-ключей (X25519 + ML-KEM-768).
// Новый публичный ключ мгновенно попадает в vsm:// URI, QR, client.json и /sub.
async function generatePQKeys() {
  try {
    const res = await api('api/pq/generate', { method: 'POST' });
    state.pqPublicKey = res.pqPublicKey || '';
    const view = document.getElementById('pq-pub-view');
    if (view) view.value = state.pqPublicKey;
    const en = document.getElementById('cd-pq-en');
    if (en) en.checked = !!state.pqPublicKey;
    toast('PQ-ключи сгенерированы (ML-KEM-768). Экспортированы в vsm:// и /sub (Hot-Reload)');
  } catch (err) { toast(err.message, 'err'); }
}

// reloadCoreConfig — POST /api/reload: конфиг + TLS с диска, живые сессии не рвутся.
async function reloadCoreConfig() {
  try {
    await api('api/reload', { method: 'POST' });
    const hint = document.getElementById('reload-hint');
    if (hint) hint.textContent = 'Готово: конфиг + TLS перечитаны (' + new Date().toLocaleTimeString('ru-RU', { hour12: false }) + '), сессии не тронуты.';
    toast('TLS/Config перезагружены (Hot-Reload, без разрыва сессий)');
  } catch (err) { toast(err.message, 'err'); }
}

async function loadSettings() {
  try {
    const s = await api('api/settings');
    document.getElementById('set-domain').value = s.publicDomain || '';
    document.getElementById('set-listen').value = s.listenAddr || '';
    document.getElementById('set-ratelimit').value = s.rateLimitPerMin || 30;
    document.getElementById('set-cert').value = s.tlsCertFile || '';
    document.getElementById('set-key').value = s.tlsKeyFile || '';
    document.getElementById('set-block-private').checked = !s.allowPrivate;
    document.getElementById('set-blocked-domains').value = (s.blockedDomains || []).join('\n');
    document.getElementById('set-blocked-cidrs').value = (s.blockedCidrs || []).join('\n');
    document.getElementById('set-blocked-ports').value = (s.blockedPorts || []).join(', ');
    document.getElementById('set-server-pub').value = s.serverPubHex || '';
    const presetEl = document.getElementById('cd-preset-file');
    if (presetEl) presetEl.value = s.camouflagePresetFile || '';
    const mtEl = document.getElementById('set-metrics-token');
    if (mtEl) mtEl.value = s.metricsToken || '';
    // V5: AdBlock, анти-слив, outbound-правила, кластер, вебхуки, бэкапы, 2FA.
    document.getElementById('set-adblock-en').checked = !!s.adblockEnabled;
    document.getElementById('set-adblock-file').value = s.adblockListFile || '';
    document.getElementById('set-max-unique-ips').value = s.maxUniqueIPs || 0;
    document.getElementById('set-max-devices').value = s.maxDevices || 0;
    state.clusterRole = s.clusterRole || 'standalone';
    document.querySelectorAll('#cluster-role-seg .seg-btn').forEach(b => b.classList.toggle('active', b.dataset.val === state.clusterRole));
    const roleTag = document.getElementById('cluster-role-tag');
    if (roleTag) {
      roleTag.textContent = state.clusterRole;
      roleTag.className = 'tag ' + (state.clusterRole === 'standalone' ? 'info' : 'ok');
    }
    document.getElementById('set-cluster-peers').value = (s.clusterPeers || []).join('\n');
    document.getElementById('set-cluster-secret').value = ''; // write-only: показываем только «задан»
    const csHint = document.getElementById('set-cluster-secret');
    if (csHint) csHint.placeholder = s.clusterSecretSet ? 'задан (введите новый для замены)' : '••••••••';
    renderWebhookRows(s.alertWebhooks || []);
    renderOutboundRows(s.outboundRules || []);
    document.getElementById('set-backup-interval').value = s.backupIntervalHours || 0;
    const bpEl = document.getElementById('set-backup-pass');
    if (bpEl) bpEl.placeholder = s.backupPassphraseSet ? 'задан (введите новый для замены)' : '••••••••';
    const totpTag = document.getElementById('totp-status-tag');
    if (totpTag) {
      totpTag.textContent = s.totpEnabled ? 'ВКЛЮЧЕНА' : 'ВЫКЛЮЧЕНА';
      totpTag.className = 'tag ' + (s.totpEnabled ? 'ok' : 'warn');
    }
    if (!document.getElementById('tls-gen-domains').value && s.publicDomain) {
      document.getElementById('tls-gen-domains').value = s.publicDomain.split(':')[0] + ', 127.0.0.1';
    }
  } catch {}
}

function addBlockedPort(port) {
  const el = document.getElementById('set-blocked-ports');
  const cur = el.value.split(/[,\s]+/).map(x => parseInt(x, 10)).filter(n => n > 0 && n <= 65535);
  if (!cur.includes(port)) { cur.push(port); el.value = cur.join(', '); toast(`Порт ${port} добавлен в ACL`); }
}

async function saveSettings() {
  const blockedDomains = document.getElementById('set-blocked-domains').value.split('\n').map(s => s.trim()).filter(Boolean);
  const blockedCidrs = document.getElementById('set-blocked-cidrs').value.split('\n').map(s => s.trim()).filter(Boolean);
  const blockedPorts = document.getElementById('set-blocked-ports').value.split(/[,\s]+/).map(x => parseInt(x, 10)).filter(n => n > 0 && n <= 65535);
  try {
    await api('api/settings', {
      method: 'PUT',
      body: JSON.stringify({
        publicDomain: document.getElementById('set-domain').value.trim(),
        allowPrivate: !document.getElementById('set-block-private').checked,
        blockedDomains, blockedCidrs, blockedPorts,
        rateLimitPerMin: parseInt(document.getElementById('set-ratelimit').value, 10) || 30,
        tlsCertFile: document.getElementById('set-cert').value.trim(),
        tlsKeyFile: document.getElementById('set-key').value.trim(),
        camouflagePresetFile: (document.getElementById('cd-preset-file')?.value || '').trim(),
        metricsToken: (document.getElementById('set-metrics-token')?.value || '').trim(),
        // V5: AdBlock, анти-слив, outbound-правила, кластер, вебхуки, бэкапы.
        adblockEnabled: document.getElementById('set-adblock-en').checked,
        adblockListFile: document.getElementById('set-adblock-file').value.trim(),
        maxUniqueIPs: parseInt(document.getElementById('set-max-unique-ips').value, 10) || 0,
        maxDevices: parseInt(document.getElementById('set-max-devices').value, 10) || 0,
        outboundRules: collectOutboundRules(),
        clusterRole: state.clusterRole || 'standalone',
        clusterSecret: document.getElementById('set-cluster-secret').value,
        clusterPeers: document.getElementById('set-cluster-peers').value.split('\n').map(s => s.trim()).filter(Boolean),
        alertWebhooks: collectWebhooks(),
        backupIntervalHours: parseInt(document.getElementById('set-backup-interval').value, 10) || 0,
        backupPassphrase: document.getElementById('set-backup-pass').value,
      }),
    });
    toast('Настройки сервера и ACL применены (Hot-Reload)');
  } catch (err) { toast(err.message, 'err'); }
}

function genMetricsToken() {
  const arr = new Uint8Array(24); crypto.getRandomValues(arr);
  const tok = Array.from(arr, b => b.toString(16).padStart(2, '0')).join('');
  const el = document.getElementById('set-metrics-token');
  if (el) el.value = tok;
  toast('Токен сгенерирован — нажмите «Сохранить настройки»');
}

/* V5: вебхуки, outbound-правила, TOTP, аудит, бэкап-сейчас */

// renderWebhookRows — редактор каналов алертов (telegram/discord/generic).
function renderWebhookRows(hooks) {
  const box = document.getElementById('webhook-rows');
  if (!box) return;
  box.innerHTML = '';
  hooks.forEach(addWebhookRow);
}

function addWebhookRow(wh = {}) {
  const box = document.getElementById('webhook-rows');
  if (!box) return;
  const div = document.createElement('div');
  div.className = 'wh-row';
  div.style.cssText = 'display:flex;gap:8px;align-items:center;margin-bottom:6px';
  div.innerHTML = `
    <select class="input wh-type mono" style="width:130px">
      <option value="generic"${(wh.type || 'generic') === 'generic' ? ' selected' : ''}>generic</option>
      <option value="telegram"${wh.type === 'telegram' ? ' selected' : ''}>telegram</option>
      <option value="discord"${wh.type === 'discord' ? ' selected' : ''}>discord</option>
    </select>
    <input class="input mono wh-url" type="text" placeholder="https://hooks.../sendMessage?chat_id=..." value="${esc(wh.url || '')}" style="flex:1">
    <button type="button" class="btn btn-danger btn-sm" data-act="remove-webhook">✕</button>`;
  box.appendChild(div);
}

// collectWebhooks — каналы из DOM (пустые URL отбрасываются).
function collectWebhooks() {
  return Array.from(document.querySelectorAll('#webhook-rows .wh-row')).map(row => ({
    type: row.querySelector('.wh-type').value,
    url: row.querySelector('.wh-url').value.trim(),
  })).filter(w => w.url);
}

// renderOutboundRows — редактор outbound-правил (домены -> SOCKS5-прокси).
function renderOutboundRows(rules) {
  const tbody = document.getElementById('outbound-tbody');
  if (!tbody) return;
  tbody.innerHTML = '';
  rules.forEach(addOutboundRule);
}

function addOutboundRule(rule = {}) {
  const tbody = document.getElementById('outbound-tbody');
  if (!tbody) return;
  const tr = document.createElement('tr');
  tr.innerHTML = `
    <td><textarea class="textarea mono ob-domains" rows="2" placeholder="netflix.com&#10;*.hulu.com">${esc((rule.domains || []).join('\n'))}</textarea></td>
    <td><input class="input mono ob-proxy" type="text" placeholder="socks5://127.0.0.1:40000" value="${esc(rule.proxy || '')}"></td>
    <td><button class="btn btn-danger btn-sm" data-act="remove-outbound-rule">✕</button></td>`;
  tbody.appendChild(tr);
}

// collectOutboundRules — правила из DOM (пустые прокси/домены отбрасываются).
function collectOutboundRules() {
  return Array.from(document.querySelectorAll('#outbound-tbody tr')).map(tr => ({
    domains: tr.querySelector('.ob-domains').value.split(/[\n,]+/).map(s => s.trim()).filter(Boolean),
    proxy: tr.querySelector('.ob-proxy').value.trim(),
  })).filter(r => r.proxy && r.domains.length);
}

/* V5: 2FA (TOTP) */

// totpEnable — генерирует новый секрет, показывает QR + otpauth.
async function totpEnable() {
  try {
    const res = await api('api/totp/setup', { method: 'POST', body: JSON.stringify({}) });
    document.getElementById('totp-qr-img').src = res.qrDataUrl || '';
    document.getElementById('totp-secret-view').textContent = res.secret || '';
    document.getElementById('totp-setup-box').classList.remove('hidden');
    document.getElementById('totp-code').value = '';
    const tag = document.getElementById('totp-status-tag');
    if (tag) { tag.textContent = 'ЖДЁТ ПОДТВЕРЖДЕНИЯ'; tag.className = 'tag warn'; }
    toast('Секрет 2FA сгенерирован — отсканируйте QR и подтвердите кодом');
  } catch (err) { toast(err.message, 'err'); }
}

// totpDisable — выключает 2FA.
async function totpDisable() {
  if (!confirm('Выключить двухфакторную аутентификацию?')) return;
  try {
    await api('api/totp/setup', { method: 'POST', body: JSON.stringify({ disable: true }) });
    document.getElementById('totp-setup-box').classList.add('hidden');
    const tag = document.getElementById('totp-status-tag');
    if (tag) { tag.textContent = 'ВЫКЛЮЧЕНА'; tag.className = 'tag warn'; }
    toast('2FA выключена');
  } catch (err) { toast(err.message, 'err'); }
}

// totpVerify — проверка кода из приложения против секрета панели.
async function totpVerify() {
  try {
    await api('api/totp/verify', {
      method: 'POST',
      body: JSON.stringify({ code: document.getElementById('totp-code').value.trim() }),
    });
    const tag = document.getElementById('totp-status-tag');
    if (tag) { tag.textContent = 'ВКЛЮЧЕНА'; tag.className = 'tag ok'; }
    document.getElementById('totp-setup-box').classList.add('hidden');
    toast('2FA подтверждена: код из приложения принимается');
  } catch (err) { toast('Код не принят: ' + err.message, 'err'); }
}

// backupNow — внеплановый зашифрованный бэкап (POST /api/backup/now).
async function backupNow() {
  try {
    const res = await api('api/backup/now', { method: 'POST' });
    toast(`Зашифрованный бэкап создан: ${res.file}`);
  } catch (err) { toast(err.message, 'err'); }
}

/* V5: Audit Log */
async function loadAudit() {
  try {
    const { entries } = await api('api/audit?limit=300');
    state.audit = entries || [];
    renderAudit();
  } catch {}
}

function renderAudit() {
  const q = (document.getElementById('audit-search')?.value || '').trim().toLowerCase();
  const rows = state.audit.filter(e => {
    if (state.auditAction && e.action !== state.auditAction) return false;
    if (q && !`${e.actor} ${e.target} ${e.ip} ${e.detail} ${e.action}`.toLowerCase().includes(q)) return false;
    return true;
  });
  const tbody = document.getElementById('audit-tbody');
  if (!tbody) return;
  tbody.innerHTML = rows.length
    ? rows.map(e => `<tr>
        <td class="mono sub">${fmtTime(e.ts)}</td>
        <td class="mono">${esc(e.actor)}</td>
        <td><span class="tag info">${esc(e.action)}</span></td>
        <td class="mono">${esc(e.target || '—')}</td>
        <td class="mono">${esc(e.ip || '—')}</td>
        <td class="sub">${esc(e.detail || '')}</td>
      </tr>`).join('')
    : `<tr><td colspan="6" class="sub">Записей аудита нет</td></tr>`;
}

async function loadTLSInfo() {
  try {
    const info = await api('api/tls/info');
    const tag = document.getElementById('tls-status-tag');
    if (info.configured) {
      tag.textContent = info.daysLeft > 14 ? `VALID (${info.daysLeft}d)` : `EXPIRING (${info.daysLeft}d)`;
      tag.className = `tag ${info.daysLeft > 14 ? 'ok' : 'warn'}`;
      document.getElementById('tls-kv').innerHTML = [
        ['Common Name', info.subject],
        ['SANs', (info.sans || []).join(', ') || '—'],
        ['Fingerprint (SHA256)', info.fingerprint],
        ['Осталось дней', `${info.daysLeft}`],
      ].map(([k, v]) => `<div class="spec-row"><dt>${esc(k)}</dt><dd class="mono">${esc(v)}</dd></div>`).join('');
    } else {
      tag.textContent = info.error ? 'ERROR' : 'HTTP MODE';
      tag.className = `tag ${info.error ? 'sec' : 'warn'}`;
      document.getElementById('tls-kv').innerHTML = `<div class="sub">${esc(info.error || 'TLS-сертификат не настроен (работает за reverse-proxy или в HTTP-режиме)')}</div>`;
    }
  } catch {}
}

async function generateTLSCert() {
  const domains = document.getElementById('tls-gen-domains').value.split(/[,\s]+/).map(s => s.trim()).filter(Boolean);
  try {
    const info = await api('api/tls/generate', {
      method: 'POST',
      body: JSON.stringify({
        domains,
        certPath: document.getElementById('set-cert').value.trim() || 'configs/vsm-cert.pem',
        keyPath: document.getElementById('set-key').value.trim() || 'configs/vsm-key.pem',
        validDays: 365,
      }),
    });
    document.getElementById('set-cert').value = info.certFile;
    document.getElementById('set-key').value = info.keyFile;
    toast(`Сгенерирован ECDSA сертификат (${info.subject}, ${info.daysLeft}д)`);
    loadTLSInfo();
  } catch (err) { toast(err.message, 'err'); }
}

/* LOGS */
function renderLogRow(e) {
  const cls = e.level === 'SEC' ? 'sec' : e.level === 'WARN' ? 'warn' : e.level === 'INFO' ? 'info' : '';
  return `<tr>
    <td class="mono sub">${fmtTime(e.time)}</td>
    <td><span class="tag ${cls}">${esc(e.level)}</span></td>
    <td class="mono sub">${esc(e.category)}</td>
    <td class="mono">${esc(e.ip || '—')}</td>
    <td class="mono">${esc(e.user || '—')}</td>
    <td>${esc(e.message)}</td>
  </tr>`;
}
async function loadLogs() {
  try {
    const lvl = state.logLevel;
    const { logs } = await api(`api/logs${lvl ? `?level=${encodeURIComponent(lvl)}` : ''}`);
    state.logs = logs || [];
    renderLogs();
  } catch {}
}
function renderLogs() {
  const q = document.getElementById('log-search').value.trim().toLowerCase();
  const rows = state.logs.filter(e => !q || `${e.message} ${e.ip} ${e.user} ${e.category}`.toLowerCase().includes(q));
  document.getElementById('logs-tbody').innerHTML = rows.length
    ? rows.map(renderLogRow).join('')
    : `<tr><td colspan="6" class="sub">Нет записей</td></tr>`;
}
function toggleLogPause() {
  state.logPaused = !state.logPaused;
  document.getElementById('btn-log-pause').textContent = state.logPaused ? 'Возобновить' : 'Пауза';
}

/* CREDENTIALS & BACKUP */
document.getElementById('cred-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await api('api/credentials', {
      method: 'POST',
      body: JSON.stringify({
        currentPassword: document.getElementById('cred-cur').value,
        newUsername: document.getElementById('cred-user').value.trim(),
        newPassword: document.getElementById('cred-new').value,
      }),
    });
    document.getElementById('cred-cur').value = '';
    document.getElementById('cred-new').value = '';
    toast('Пароль администратора обновлён');
  } catch (err) { toast(err.message, 'err'); }
});

async function restoreBackup(input) {
  const file = input.files && input.files[0];
  if (!file) return;
  try {
    const text = await file.text();
    JSON.parse(text);
    await api('api/backup', { method: 'POST', body: text });
    toast('Бэкап восстановлен (Hot-Reload)');
    loadAllInitial();
  } catch (err) { toast(`Ошибка: ${err.message}`, 'err'); }
  finally { input.value = ''; }
}

/* BOOT */
(async () => {
  try { await api('api/me'); showApp(); }
  catch { showLogin(); }
})();

/* Делегирование действий: весь интерактив идёт через data-act (эталон «Терминал оператора», без inline onclick). */
const ACTS = {
  'tab': el => switchTab(el.dataset.val),
  'new-client': () => { switchTab('clients'); openUserDrawer(); },
  'open-user-drawer': () => openUserDrawer(),
  'edit-user': el => openUserDrawer(el.dataset.val),
  'share': el => openShareDrawer(el.dataset.val),
  'kick-session': el => kickSession(el.dataset.val),
  'reset-traffic': el => resetTraffic(el.dataset.val),
  'delete-user': el => deleteUser(el.dataset.val),
  'reset-traffic-all': () => resetAllTraffic(),
  'export-uris': () => exportAllURIs(),
  'open-bulk': () => openBulkModal(),
  'close-drawer': el => closeDrawer(el.dataset.val),
  'gen-psk': () => genRandomPSK(),
  'set-expire-days': el => setExpireDays(Number(el.dataset.val)),
  'quick-streaming': () => quickSetupStreaming(),
  'save-camouflage': () => saveCamouflage(),
  'apply-preset': el => applyPreset(el.dataset.val),
  'probe-decoy': () => probeDecoySite(),
  'select-camo-mode': el => selectCamoMode(el.dataset.val),
  'add-page-row': () => addPageRow(),
  'add-page-path': el => addPageRow({ path: el.dataset.val, weight: 1, delayMinMs: 140, delayMaxMs: 480, fetchAssets: true }),
  'add-asset': el => addAssetPath(el.dataset.val),
  'remove-page-row': el => { const tr = el.closest('tr'); if (tr) tr.remove(); updateCamoPipeline(); },
  'cdn-rf-preset': () => applyCDNRFPreset(),
  'vps-fast-preset': () => applyVPSFastPreset(),
  'dpi-optimal': () => applyOptimalDPI(),
  'save-transport': () => saveTransport(),
  'load-sessions': () => loadSessions(),
  'load-logs': () => loadLogs(),
  'toggle-log-pause': () => toggleLogPause(),
  'save-settings': () => saveSettings(),
  'add-blocked-port': el => addBlockedPort(Number(el.dataset.val)),
  'gen-metrics-token': () => genMetricsToken(),
  'copy-input': el => copyText(document.getElementById(el.dataset.val).value),
  'gen-tls': () => generateTLSCert(),
  'download-json': () => downloadClientJSON(),
  'pq-generate': () => generatePQKeys(),
  'reload-core': () => reloadCoreConfig(),
  // V5: 2FA, аудит, бэкапы, устройства, вебхуки, outbound-правила.
  'totp-enable': () => totpEnable(),
  'totp-disable': () => totpDisable(),
  'totp-verify': () => totpVerify(),
  'backup-now': () => backupNow(),
  'load-audit': () => loadAudit(),
  'load-devices': el => loadDevices(currentDrawerUserName()),
  'reset-devices': el => resetDevices(currentDrawerUserName()),
  'add-webhook': () => addWebhookRow(),
  'remove-webhook': el => { const row = el.closest('.wh-row'); if (row) row.remove(); },
  'add-outbound-rule': () => addOutboundRule(),
  'remove-outbound-rule': el => { const tr = el.closest('tr'); if (tr) tr.remove(); },
};
document.addEventListener('click', (ev) => {
  const el = ev.target.closest('[data-act]');
  if (!el) return;
  const fn = ACTS[el.dataset.act];
  if (!fn) return;
  ev.preventDefault();
  fn(el);
});

/* Часы в командной строке (эталон: терминальная шапка). */
const clockEl = document.getElementById('clock');
if (clockEl) setInterval(() => { clockEl.textContent = new Date().toLocaleTimeString('ru-RU', { hour12: false }); }, 1000);
