'use strict';
/* Administrator pages: dashboard, clients, client detail, sessions and server. */

/* ------------------------------------------------------------ telegram */
async function telegramDialog(name) {
  const url = `/api/clients/${encodeURIComponent(name)}/telegram`;
  let info;
  try { info = await api(url); } catch (e) { toast(e.message, 'err'); return; }
  const telegram = h('input', { class: 'input', value: info.telegram ? '@' + info.telegram : '', placeholder: '@username', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Telegram username' });
  const linkState = h('p', { class: 'small muted', style: 'margin:0' });
  const showTelegram = () => setChildren(linkState,
    !info.bot ? 'The bot is off. Set OVPN_TELEGRAM_BOT_TOKEN in .env and recreate the web container.'
      : !info.telegram ? `No username: the bot ignores this client. Bot: t.me/${info.bot_username || '…'}`
      : info.telegram_linked ? `Linked to ${info.telegram_name || '@' + info.telegram}. Only this account gets answers.`
      : `Not linked. The client opens t.me/${info.bot_username || '…'} and presses Start.`);
  showTelegram();
  return dialog({ title: 'Telegram · ' + name, body: h('div', { class: 'form' },
    h('p', null, 'The client gets profiles and manages devices in the bot. To cut access, suspend or revoke the client.'),
    h('div', { class: 'row', style: 'align-items:flex-end' }, field('Telegram username', telegram),
      h('button', { class: 'btn', onClick: async () => {
        try { info = await withToast(api(url, { method: 'PUT', body: { username: telegram.value } }), 'Telegram username saved'); showTelegram(); } catch (_) {}
      } }, 'Save')),
    linkState),
    buttons: [{ label: 'Done', cls: 'primary', value: true }] });
}



/* ------------------------------------------------------------ dashboard */
// Traffic comes over OpenVPN, the Apple relay and Xray; "bytes_*" is their sum.
const SOURCES = [['all', 'All'], ['vpn', 'OpenVPN'], ['relay', 'Apple relay'], ['xray', 'Xray']];
// A value of a traffic object ({bytes_in, bytes_out, vpn: {...}, relay: {...}}) or of a chart
// point ({bytes_in, vpn_in, relay_in, ...}) for one source. dir: "in" = upload, "out" = download.
function trafficOf(t, dir, src) {
  if (!t) return 0;
  if (!src || src === 'all') return t['bytes_' + dir] || 0;
  return (t[src] ? t[src]['bytes_' + dir] : t[`${src}_${dir}`]) || 0;
}
function splitText(t, dir) {
  const xray = trafficOf(t, dir, 'xray');
  return `OpenVPN ${fmtBytes(trafficOf(t, dir, 'vpn'))} · relay ${fmtBytes(trafficOf(t, dir, 'relay'))}` + (xray ? ` · Xray ${fmtBytes(xray)}` : '');
}
function viaTag(s) {
  if (s.via !== 'relay') return h('span', { class: 'via-tag', title: s.proto === 'tcp' ? 'OpenVPN over the TCP fallback' : 'OpenVPN' }, 'OpenVPN' + (s.proto ? ' ' + s.proto : ''));
  const t = { http2: 'h2', http3: 'h3', 'http2+http3': 'h2 + h3' }[s.transport] || '';
  return h('span', { class: 'via-tag relay', title: 'Apple relay' + (t ? ' over ' + s.transport.replace(/http/g, 'HTTP/').replace('+', ' and ') : '') }, 'Relay' + (t ? ' ' + t : ''));
}

// A channel as a neutral chip; filled while connected.
function channelChip(label, live, title) { return h('span', { class: 'chip' + (live ? ' live' : ''), title: title || null }, label); }
// A value that means "working": green text with a dot.
function good(text) { return h('span', { class: 'good-text' }, h('span', { class: 'dot ok' }), ' ', text); }
function plural(n, word) { return `${fmtNum(n)} ${word}${n === 1 ? '' : 's'}`; }
// An attention item's button: a link to the place to fix it, or the endpoint that fixes it.
function attentionAction(item, after) {
  const a = item.action;
  if (!a) return null;
  if (a.href) return h('a', { class: 'btn sm', href: a.href }, a.label);
  return h('button', { class: 'btn sm', onClick: async e => {
    e.currentTarget.disabled = true;
    try { await withToast(api(a.call, { method: 'POST' }), a.label + ': done'); after(); } catch (_) { /* toast shown */ }
  } }, a.label);
}

// The state first (what needs action, services, who is connected), then the traffic charts.
function dashboardView(el) {
  const sub = h('span', null, 'loading…');
  const attention = h('section', { class: 'card attention', 'aria-labelledby': 'att-title' });
  const services = h('div', { class: 'services' });
  const liveTable = h('div');
  const traffic = trafficPanel();
  el.append(topbar('Overview', sub,
    h('button', { class: 'btn primary', onClick: () => newClientDialog(loadAttention) }, icon('plus'), 'New client')),
    h('div', { class: 'stack' }, attention, card('Services', services),
      card('Connected now', liveTable, h('a', { class: 'btn sm ghost', href: '#/sessions' }, 'All sessions →')),
      traffic.element));

  function drawAttention(a) {
    const items = a.attention, errors = items.filter(i => i.level === 'error').length, warns = items.length - errors;
    attention.replaceChildren(
      h('div', { class: 'card-h attention-h' }, h('h2', { id: 'att-title' }, 'Needs attention'),
        items.length ? h('span', { class: 'small ink2 att-counts' }, errors ? [h('span', { class: 'dot err' }), ' ' + plural(errors, 'error')] : null,
          errors && warns ? ' · ' : null, warns ? [h('span', { class: 'dot soon' }), ' ' + plural(warns, 'warning')] : null) : null),
      items.length ? h('ul', { class: 'att-list' }, items.map(i => h('li', { class: 'att-row' },
        h('span', { class: 'att-level' }, h('span', { class: 'dot ' + (i.level === 'error' ? 'err' : 'soon') }), i.level === 'error' ? 'Error' : 'Warning'),
        h('div', { class: 'att-text' }, h('b', null, i.title), i.detail ? h('span', { class: 'small ink2' }, i.detail) : null),
        attentionAction(i, loadAttention))))
        : h('div', { class: 'empty att-clear good-text' }, h('span', { class: 'dot ok' }), ' Nothing needs attention'));
    services.replaceChildren(...a.services.map(s => h('div', { class: 'service', title: s.up === null ? 'Off' : s.up ? 'Up' : 'Down' },
      h('span', { class: 'dot ' + (s.up === null ? 'off' : s.up ? 'ok' : 'err') }),
      h('div', { class: 'service-text' }, h('b', null, s.name), h('span', { class: 'small muted' }, s.detail)))));
  }
  function renderLiveTable(live) {
    const rows = [...live.clients.map(c => ({ via: 'vpn', name: c.cn, c })), ...(live.relay || []).map(c => ({ via: 'relay', name: c.client, c }))]
      .sort((a, b) => a.name.localeCompare(b.name) || a.via.localeCompare(b.via));
    if (!rows.length) {
      liveTable.replaceChildren(h('div', { class: 'empty' }, live.connected || live.relay_ready ? 'No clients connected' : ['OpenVPN unreachable: ', live.error || '']));
      return;
    }
    const now = live.server_time || Math.floor(Date.now() / 1000);
    const who = name => h('td', { class: 'name-cell' }, h('a', { href: '#/clients/' + encodeURIComponent(name) }, h('span', { class: 'dot-live' }), name));
    liveTable.replaceChildren(h('div', { class: 'table-wrap' }, h('table', { class: 'tbl' },
      h('thead', null, h('tr', null, h('th', null, 'Client'), h('th', null, 'Channel'), h('th', null, 'From'), h('th', null, 'For'), h('th', { class: 'r' }, 'Rate ↓ / ↑'), h('th', null))),
      h('tbody', null, rows.map(({ via, name, c }) => {
        if (via === 'relay') return h('tr', null, who(name), h('td', null, channelChip('Apple relay', true)),
          h('td', { class: 'small muted' }, `${plural(c.active, 'connection')} · ${c.tcp} TCP / ${c.udp} UDP · ${plural(c.destinations, 'destination')}`),
          h('td', { class: 'muted' }, '—'),
          h('td', { class: 'r num small', title: `Since the relay started: ↓ ${fmtBytes(c.bytes_down)} · ↑ ${fmtBytes(c.bytes_up)}` }, fmtBits(c.rate_down) + ' / ' + fmtBits(c.rate_up)),
          h('td', null));
        const proto = addrParts(c.real_address)[1];
        return h('tr', null, who(name),
          h('td', null, channelChip('OpenVPN' + (proto ? ' · ' + proto.toUpperCase() : ''), true, proto === 'tcp' ? 'OpenVPN over the TCP fallback' : 'OpenVPN')),
          h('td', { class: 'mono small', title: c.vpn_ip ? 'VPN address ' + c.vpn_ip : null }, addrParts(c.real_address)[0] || '—'),
          h('td', { class: 'nowrap', title: 'Since ' + fmtDateTime(c.connected_since) }, fmtDur(now - c.connected_since)),
          h('td', { class: 'r num small', title: `This connection: ↓ ${fmtBytes(c.bytes_out)} · ↑ ${fmtBytes(c.bytes_in)}` }, fmtBits(c.rate_out) + ' / ' + fmtBits(c.rate_in)),
          h('td', { class: 'actions' }, h('button', { class: 'btn sm', onClick: async () => { if (await confirmDialog('Disconnect client', `Disconnect ${name}? The device usually reconnects by itself.`, 'Disconnect', true)) await withToast(api(`/api/clients/${encodeURIComponent(name)}/disconnect`, { method: 'POST', body: { cid: c.cid } }), 'Disconnected'); } }, 'Disconnect')));
      })))));
  }
  function renderLive(live) {
    const a = state.attention;
    sub.textContent = (live.connected ? shortVer(live.version) || 'OpenVPN' : 'OpenVPN unreachable') + (a ? ` · ${plural(a.counts.valid, 'valid client')}` : '') + ` · ${onlineClients(live).size} online`;
    renderLiveTable(live);
  }
  if (state.attention) drawAttention(state.attention);
  else attention.replaceChildren(h('div', { class: 'card-h' }, h('h2', null, 'Needs attention')), h('div', { class: 'empty' }, 'Loading…'));
  if (state.live) renderLive(state.live);
  loadAttention();
  traffic.load();
  every(60000, traffic.load);
  return { onLive: live => { renderLive(live); traffic.onLive(live); }, onAttention: a => { drawAttention(a); if (state.live) renderLive(state.live); } };
}

/* -------------------------------------------------------------- clients */
// A small menu under a button; it lives in <body>, so a scrolling table cannot cut it off.
function menuButton(label, items, cls) {
  let menu = null;
  const close = () => { if (menu) { menu.remove(); menu = null; document.removeEventListener('click', outside, true); window.removeEventListener('scroll', close, true); window.removeEventListener('resize', close); } };
  const outside = e => { if (menu && !menu.contains(e.target) && !button.contains(e.target)) close(); };
  const button = h('button', { class: 'btn ' + (cls || 'sm'), 'aria-haspopup': 'menu', onClick: () => {
    if (menu) { close(); return; }
    menu = h('div', { class: 'menu', role: 'menu', onClick: e => { if (e.target.closest('a,button')) setTimeout(close, 0); } }, items());
    document.body.append(menu);
    const r = button.getBoundingClientRect(), w = menu.offsetWidth, hgt = menu.offsetHeight;
    menu.style.left = Math.max(8, Math.min(r.right - w, window.innerWidth - w - 8)) + 'px';
    menu.style.top = (r.bottom + hgt + 8 > window.innerHeight && r.top - hgt - 4 > 0 ? r.top - hgt - 4 : r.bottom + 4) + 'px';
    document.addEventListener('click', outside, true); window.addEventListener('scroll', close, true); window.addEventListener('resize', close);
  } }, label);
  return button;
}
// Traffic of the period in up to 24 steps (both directions together); `peak` titles the largest step.
function sparkline(values, peak = v => `Peak ${fmtBytes(v)} per step`) {
  const el = h('span', { class: 'spark' });
  const max = Math.max(0, ...(values || []));
  if (!max) { el.classList.add('flat'); el.title = 'No traffic in this period'; return el; }
  const n = values.length, W = 96, H = 24, x = i => n === 1 ? W / 2 : 1 + i * (W - 2) / (n - 1), y = v => H - 2 - (H - 5) * v / max;
  const points = values.map((v, i) => `${x(i).toFixed(1)},${y(Number(v) || 0).toFixed(1)}`);
  if (n === 1) points.push(`${(W / 2 + 6).toFixed(1)},${y(values[0]).toFixed(1)}`), points.unshift(`${(W / 2 - 6).toFixed(1)},${y(values[0]).toFixed(1)}`);
  el.innerHTML = `<svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" aria-hidden="true"><polygon class="area" points="${points[0].split(',')[0]},${H - 1} ${points.join(' ')} ${points[points.length - 1].split(',')[0]},${H - 1}"/><polyline class="line" points="${points.join(' ')}"/></svg>`;
  el.title = peak(max);
  return el;
}
// The channels a client has, as chips: filled while connected, outlined for a relay profile never installed.
function channelChips(c) {
  const d = c.devices || {}, k = d.configs || {}, chips = [];
  if (c.state === 'valid' || d.vpn) chips.push(channelChip(d.vpn ? `OpenVPN · ${d.vpn} live` : 'OpenVPN', !!d.vpn,
    d.vpn ? `${plural(d.vpn, 'OpenVPN connection')} now, one per device` : 'One profile for every device'));
  if (d.relay) chips.push(channelChip(d.relay > 1 ? `Relay · ${d.relay} live` : 'Relay · live', true, `Apple relay devices with an open connection (${plural((c.relay_live || {}).active || 0, 'connection')})`));
  else if (k.relay) chips.push(channelChip(`Relay ${k.relay}/${k.limit}`, false, 'Apple relay devices installed / configs this client may hold (relay devices and Xray devices together)'));
  if (k.waiting && !d.relay) chips.push(h('span', { class: 'chip outline', title: 'A relay profile was downloaded or sent but never installed' }, 'Relay · not installed'));
  if (d.xray) chips.push(channelChip('Xray · live', true, 'Xray devices that 3x-ui reports online (recent traffic)'));
  else if (k.xray) chips.push(channelChip(`Xray ${k.xray}`, false, 'Xray devices and single keys'));
  return h('span', { class: 'chip-row' }, chips.length ? chips : h('span', { class: 'muted small' }, '—'));
}
// Text and a thin bar of the certificate's remaining validity; the warning colour under 30 days.
function certCell(c) {
  if (c.state === 'revoked') return h('span', { class: 'cert-text' }, h('span', { class: 'dot err' }), ' Revoked');
  if (c.state === 'expired' || (c.days_left !== null && c.days_left < 0)) return h('span', { class: 'cert-text' }, h('span', { class: 'dot err' }), ' Expired');
  if (!c.expires) return h('span', { class: 'muted' }, '—');
  const soon = c.days_left !== null && c.days_left < 30;
  const span = c.cert && c.cert.not_before ? c.expires - c.cert.not_before : 365 * 86400;
  const fill = h('i');
  fill.style.setProperty('--w', Math.max(3, Math.min(100, c.days_left * 86400 / span * 100)).toFixed(1) + '%');
  return h('div', { class: 'cert' + (soon ? ' soon' : ''), title: 'Expires ' + fmtDateTime(c.expires) },
    h('span', { class: 'cert-text' }, soon ? `${c.days_left} day${c.days_left === 1 ? '' : 's'} left` : fmtDate(c.expires),
      c.previous ? h('span', { class: 'muted' }, ' · renewed') : null),
    h('span', { class: 'cert-bar' }, fill));
}
function accessCell(c) {
  return h('div', { class: 'access-cell' },
    h('span', null, c.guest ? 'Guest' : 'Full'),
    c.suspended || c.tfa || c.static_ip ? h('span', { class: 'small muted' },
      c.suspended ? [h('span', { class: 'dot soon' }), ' suspended'] : null,
      c.suspended && (c.tfa || c.static_ip) ? ' · ' : null, c.tfa ? '2FA' : null,
      c.tfa && c.static_ip ? ' · ' : null, c.static_ip || null) : null);
}
// The client's Telegram in words and colour: green once the person has opened the bot, orange while
// only the username is saved.
function telegramState(t) {
  if (t && t.linked) return { dot: 'ok', badge: 'online', text: t.username ? '@' + t.username : t.name || 'Telegram', sub: 'linked', title: `Linked${t.name ? ' to ' + t.name : ''}: the client uses the bot` };
  if (t && t.username) return { dot: 'soon', badge: 'expiring', text: '@' + t.username, sub: 'not linked yet', title: 'The username is saved, but the client has not pressed Start in the bot yet' };
  return { dot: 'off', badge: 'plain', text: 'no Telegram', sub: '', title: 'No Telegram username: the bot ignores this client' };
}
function contactCell(c) {
  const t = telegramState(c.telegram), none = t.dot === 'off';
  return h('div', { class: 'contact-cell' },
    h('span', { class: none ? 'muted' : '', title: t.title }, h('span', { class: 'dot ' + t.dot }), ' ', t.text),
    t.sub ? h('span', { class: 'small muted' }, t.sub) : null,
    c.email ? h('span', { class: 'small muted', title: 'Links were last emailed to ' + c.email }, c.email) : null);
}
// Deleting a client with a working certificate revokes it first (the server does both).
const confirmDelete = list => confirmDialog(list.length === 1 ? 'Delete client' : 'Delete clients',
  `${list.map(c => c.name).join(', ')}: ${list.some(c => c.state !== 'revoked') ? 'certificates are revoked and devices disconnected now. ' : ''}Profiles, keys, static IP, 2FA and note are removed. The name, email and Telegram account can be used again. Traffic history is kept. This cannot be undone.`, 'Delete', true);
// "Send profile ▾": the ways to hand a valid client its profiles.
function sendMenu(c, cls, after) {
  if (c.state !== 'valid') return null;
  const enc = encodeURIComponent(c.name);
  return menuButton(['Send profile', h('span', { 'aria-hidden': 'true' }, ' ▾')], () => [
    h('a', { class: 'btn', role: 'menuitem', href: `/api/clients/${enc}/ovpn`, download: c.name + '.ovpn' }, icon('download'), 'OpenVPN config'),
    c.relay_available ? relayButton(c) : null,
    h('button', { class: 'btn', role: 'menuitem', onClick: () => shareDialog(c.name, c.relay_available, c.xray_available) }, 'One-time link…'),
    c.suspended ? null : h('button', { class: 'btn', role: 'menuitem', onClick: () => emailDialog(c.name, c.relay_available, c.xray_available) }, 'Email…'),
    h('button', { class: 'btn', role: 'menuitem', onClick: () => telegramDialog(c.name).then(after) }, 'Telegram…')], cls);
}
// Saved views of the client list (filter, sort, search), listed in the sidebar.
function savedViews() { try { return JSON.parse(localStorage.getItem('clients:views') || '[]') || []; } catch (_) { return []; } }
function storeViews(list) { try { localStorage.setItem('clients:views', JSON.stringify(list)); } catch (_) {} drawSavedViews(); }
function drawSavedViews() {
  const box = $('#saved-views');
  if (!box) return;
  const list = savedViews();
  box.hidden = !list.length;
  setChildren(box, h('span', { class: 'side-label' }, 'Saved views'), list.map((v, i) => h('div', { class: 'saved-view' },
    h('a', { href: '#/clients?view=' + i }, v.name),
    h('button', { class: 'btn ghost sm', title: 'Forget this view', 'aria-label': 'Forget the view ' + v.name, onClick: () => storeViews(list.filter((_, j) => j !== i)) }, icon('x')))));
}

function clientsView(el) {
  const saved = (() => { try { return JSON.parse(localStorage.getItem('clients:view') || '{}') || {}; } catch (_) { return {}; } })();
  const MAIN = [['all', 'All'], ['online', 'Online'], ['expiring', 'Needs renewal'], ['never', 'Never connected'], ['guests', 'Guests'], ['suspended', 'Suspended']];
  const MORE = [['vpn', 'On OpenVPN'], ['relay', 'On relay'], ['xray', 'On Xray'], ['valid', 'Valid'], ['notg', 'Telegram not linked'], ['revoked', 'Revoked or expired']];
  const FILTERS = MAIN.concat(MORE);
  const SORTS = ['default', 'name', 'expires', 'seen', 'traffic', 'dl', 'ul', 'sessions'];
  let rows = [], search = '', showInactive = false;
  let filter = FILTERS.some(f => f[0] === saved.filter) ? saved.filter : 'all';
  let sort = saved.sort && SORTS.includes(saved.sort.key) ? { key: saved.sort.key, asc: !!saved.sort.asc } : { key: 'default', asc: true };
  const q = state.route.query || {};
  const view = q.view !== undefined ? savedViews()[Number(q.view)] : null;
  if (view) { filter = FILTERS.some(f => f[0] === view.filter) ? view.filter : 'all'; sort = view.sort || sort; search = view.search || ''; }
  if (FILTERS.some(f => f[0] === q.filter)) filter = q.filter;
  const selected = new Set();
  const remember = () => { try { localStorage.setItem('clients:view', JSON.stringify({ filter, sort })); } catch (_) {} };
  const phone = window.matchMedia('(max-width: 640px)');
  const wide = window.matchMedia('(min-width: 1440px)');       // room for a Contact column; else it goes under the name
  const table = h('div');
  const count = h('span');
  const bulk = h('div', { class: 'bulk-bar', hidden: true });
  const searchIn = h('input', { class: 'input search', type: 'search', value: search, placeholder: 'Name, note, IP, Telegram, email…', 'aria-label': 'Search clients', onInput: e => { search = e.target.value.toLowerCase(); draw(); } });
  const filters = h('div', { class: 'chips', role: 'group', 'aria-label': 'Filter clients' });
  const saveView = h('button', { class: 'btn sm ghost', onClick: async () => {
    const name = h('input', { class: 'input', value: (FILTERS.find(f => f[0] === filter) || ['', ''])[1] + (search ? ' · ' + search : ''), maxlength: 40 });
    const ok = await dialog({ title: 'Save this view', body: field('Name', name, 'Filter, sort and search. Stored in this browser.'),
      buttons: [{ label: 'Cancel', value: null }, { label: 'Save', cls: 'primary', value: true }] });
    if (ok && name.value.trim()) { storeViews(savedViews().concat([{ name: name.value.trim(), filter, sort, search }])); toast('View saved', 'ok'); }
  } }, 'Save view');
  el.append(topbar('Clients', count, searchIn, rangeControl(load), h('button', { class: 'btn primary', onClick: () => newClientDialog(load) }, icon('plus'), 'New client')),
    h('div', { class: 'clients-tools' }, filters, h('div', { class: 'spacer' }), saveView),
    bulk, h('section', { class: 'card' }, table));
  const onResize = () => { if (table.isConnected) draw(); else [phone, wide].forEach(m => m.removeEventListener('change', onResize)); };
  [phone, wide].forEach(m => m.addEventListener('change', onResize));

  const via = (c, k) => (c.online_via || []).includes(k);
  const matches = {
    all: () => true, online: c => c.online, vpn: c => via(c, 'vpn'), relay: c => via(c, 'relay'), xray: c => via(c, 'xray'),
    valid: c => c.state === 'valid', expiring: c => c.state === 'valid' && c.days_left !== null && c.days_left < 30,
    never: c => c.state === 'valid' && !c.online && !c.total.last_seen, guests: c => c.state === 'valid' && c.guest,
    notg: c => c.state === 'valid' && !c.telegram.linked,
    suspended: c => c.state === 'valid' && c.suspended, revoked: c => c.state === 'revoked' || c.state === 'expired' };
  const inactive = c => c.state !== 'valid';
  const enc = c => encodeURIComponent(c.name);
  const setFilter = k => { filter = k; remember(); draw(); };

  function drawFilters() {
    const pill = ([k, l]) => h('button', { class: 'chip-btn' + (k === filter ? ' active' : ''), 'aria-pressed': String(k === filter), onClick: () => setFilter(k) },
      l, k === 'all' ? null : h('span', { class: 'n' }, rows.filter(matches[k]).length));
    const extra = MORE.find(f => f[0] === filter);
    filters.replaceChildren(...[...MAIN.map(pill), extra ? pill(extra) : null].filter(Boolean),
      menuButton('+ Filter', () => MORE.map(f => h('button', { class: 'btn', role: 'menuitem', onClick: () => setFilter(f[0]) }, f[1], h('span', { class: 'muted' }, ' ' + rows.filter(matches[f[0]]).length))), 'chip-btn add'));
  }
  function activity(c) {
    if (!c.online) return h('span', { title: c.total.last_seen ? 'Last seen ' + fmtDateTime(c.total.last_seen) : '' }, c.total.last_seen ? fmtAgo(c.total.last_seen) : 'never');
    return h('span', { class: 'activity' }, h('span', { class: 'good-text' }, 'online · ',
      c.online_since ? fmtDur(Date.now() / 1000 - c.online_since) : c.relay_live ? `${fmtNum(c.relay_live.active)} conn.` : 'now'));
  }
  function topSection(c) {
    const t = c.top_section;
    if (!t) return null;
    return h('span', { class: 'split', title: 'The podkop section with the most traffic in this period' }, `${t.section === '' ? 'direct' : t.section === '?' ? 'section unknown' : t.section} ${Math.round(t.share * 100)}%`);
  }
  function trafficBox(c) {
    const t = c.traffic, all = t.bytes_in + t.bytes_out;
    return h('div', { class: 'traffic-cell', title: `↓ ${fmtBytes(t.bytes_out)} · ↑ ${fmtBytes(t.bytes_in)} · ${splitText(t, 'out')}` },
      sparkline(c.spark), h('span', { class: 'num small ink2' }, all ? fmtBytes(all) : '—'), topSection(c));
  }
  const confirmAccess = async (names, guest) => confirmDialog(guest ? 'Make guests' : 'Give full access', `${names.join(', ')}: ${guest ? 'internet only, no LAN' : 'internet, LAN and this server'}. OpenVPN devices reconnect now. The relay follows within seconds.`, guest ? 'Make guests' : 'Give full access');
  const confirmSuspend = async names => confirmDialog('Suspend', `${names.join(', ')} lose${names.length === 1 ? 's' : ''} access now on OpenVPN, the relay and Xray. Profiles and keys stay, so resuming needs nothing on the devices.`, 'Suspend', true);
  const confirmRevoke = async names => confirmDialog('Revoke certificates', `${names.join(', ')} ${names.length === 1 ? 'is' : 'are'} disconnected and cannot connect again. This cannot be undone.`, 'Revoke', true);
  function moreMenu(c) {
    const one = [c.name], path = `/api/clients/${enc(c)}`;
    return menuButton(h('span', { 'aria-label': 'More actions for ' + c.name }, '⋯'), () => [
      h('a', { class: 'btn', role: 'menuitem', href: '#/clients/' + enc(c) }, 'Open'),
      c.state === 'valid' ? h('button', { class: 'btn', role: 'menuitem', onClick: async () => { if (await confirmAccess(one, !c.guest)) { await withToast(api(path + '/access', { method: 'PUT', body: { guest: !c.guest } }), 'Access changed'); load(); } } }, c.guest ? 'Give full access…' : 'Make guest…') : null,
      c.state === 'valid' ? h('button', { class: 'btn', role: 'menuitem', onClick: async () => { if (c.suspended || await confirmSuspend(one)) { await withToast(api(path + '/suspend', { method: 'PUT', body: { suspended: !c.suspended } }), c.suspended ? 'Resumed' : 'Suspended'); load(); } } }, c.suspended ? 'Resume' : 'Suspend…') : null,
      c.state !== 'revoked' ? h('button', { class: 'btn danger-text', role: 'menuitem', onClick: async () => { if (await confirmRevoke(one)) { await withToast(api(path + '/revoke', { method: 'POST', body: {} }), 'Certificate revoked'); load(); } } }, 'Revoke…') : null,
      h('button', { class: 'btn danger-text', role: 'menuitem', onClick: async () => { if (await confirmDelete([c])) { await withToast(api(path, { method: 'DELETE' }), 'Client deleted'); load(); } } }, 'Delete…')], 'sm ghost');
  }
  function check(c) {
    return h('input', { type: 'checkbox', class: 'pick', checked: selected.has(c.name), 'aria-label': 'Select ' + c.name,
      onChange: e => { if (e.target.checked) selected.add(c.name); else selected.delete(c.name); e.target.closest('tr, .client-card').classList.toggle('picked', e.target.checked); drawBulk(); const all = table.querySelector('.pick-all'); if (all) all.checked = false; } });
  }
  async function each(names, label, call) {
    let done = 0; const failed = [];
    table.classList.add('loading');
    for (const name of names) {
      try { await call(name); done++; } catch (e) { failed.push(`${name}: ${e.message}`); }
    }
    table.classList.remove('loading');
    toast(failed.length ? `${label}: ${done} done, ${failed.length} failed (${failed[0]})` : `${label}: ${done} client${done === 1 ? '' : 's'}`, failed.length ? 'err' : 'ok');
    selected.clear(); load();
  }
  function drawBulk() {
    for (const name of [...selected]) if (!rows.some(c => c.name === name)) selected.delete(name);
    const picked = rows.filter(c => selected.has(c.name));
    bulk.hidden = !picked.length;
    if (!picked.length) return;
    const valid = picked.filter(c => c.state === 'valid'), live = picked.filter(c => c.state !== 'revoked');
    const renewable = picked.filter(c => c.state !== 'revoked' && !c.previous), suspendable = valid.filter(c => !c.suspended);
    const access = guest => async () => {
      const list = valid.filter(c => c.guest !== guest).map(c => c.name);
      if (!list.length) { toast(guest ? 'Already guests' : 'Already full access', 'ok'); return; }
      if (await confirmAccess(list, guest)) each(list, 'Access changed', name => api(`/api/clients/${encodeURIComponent(name)}/access`, { method: 'PUT', body: { guest } }));
    };
    const names = picked.map(c => c.name);
    bulk.replaceChildren(h('strong', null, `${picked.length} selected`), h('span', { class: 'bulk-names' }, names.slice(0, 4).join(', ') + (names.length > 4 ? ' …' : '')), h('span', { class: 'spacer' }),
      h('button', { class: 'btn sm', disabled: !renewable.length, title: 'New certificate, same key. The old one stays valid until revoked.', onClick: async () => {
        const list = renewable.map(c => c.name);
        if (await confirmDialog('Renew certificates', `${list.join(', ')} get a new certificate for the same key. The old certificates stay valid until you revoke them.`, 'Renew'))
          each(list, 'Renewed', name => api(`/api/clients/${encodeURIComponent(name)}/renew`, { method: 'POST', body: {} }));
      } }, 'Renew'),
      h('button', { class: 'btn sm', disabled: !valid.length, onClick: access(true) }, 'Make guest'),
      h('button', { class: 'btn sm', disabled: !valid.length, onClick: access(false) }, 'Give full access'),
      h('button', { class: 'btn sm', disabled: !suspendable.length, onClick: async () => {
        const list = suspendable.map(c => c.name);
        if (await confirmSuspend(list)) each(list, 'Suspended', name => api(`/api/clients/${encodeURIComponent(name)}/suspend`, { method: 'PUT', body: { suspended: true } }));
      } }, 'Suspend'),
      h('button', { class: 'btn sm danger-fill', disabled: !live.length, onClick: async () => {
        const list = live.map(c => c.name);
        if (await confirmRevoke(list)) each(list, 'Revoked', name => api(`/api/clients/${encodeURIComponent(name)}/revoke`, { method: 'POST', body: {} }));
      } }, 'Revoke…'),
      h('button', { class: 'btn sm danger-fill', onClick: async () => {
        if (await confirmDelete(picked)) each(names, 'Deleted', name => api(`/api/clients/${encodeURIComponent(name)}`, { method: 'DELETE' }));
      } }, 'Delete…'),
      h('button', { class: 'btn sm ghost', onClick: () => { selected.clear(); draw(); } }, 'Clear'));
  }

  const show = (...nodes) => table.replaceChildren(...nodes.filter(Boolean));
  function draw() {
    drawFilters();
    let list = rows.filter(c => {
      if (search && !(c.name.toLowerCase().includes(search) || (c.note || '').toLowerCase().includes(search) || (c.static_ip || '').includes(search)
        || ('@' + c.telegram.username).includes(search) || c.telegram.name.toLowerCase().includes(search) || c.email.toLowerCase().includes(search))) return false;
      return matches[filter](c);
    });
    const key = { name: c => c.name.toLowerCase(), expires: c => c.expires || 0, seen: c => c.online ? Infinity : c.total.last_seen || 0,
      traffic: c => c.traffic.bytes_in + c.traffic.bytes_out, dl: c => c.traffic.bytes_out, ul: c => c.traffic.bytes_in, sessions: c => c.total.sessions }[sort.key];
    if (key) list = list.slice().sort((a, b) => (key(a) > key(b) ? 1 : key(a) < key(b) ? -1 : 0) * (sort.asc ? 1 : -1));
    // Revoked and expired clients wait under one line, unless they are what was asked for.
    const fold = filter === 'all' && !search;
    const hiddenCount = fold ? list.filter(inactive).length : 0;
    if (fold && !showInactive) list = list.filter(c => !inactive(c));
    else if (fold) list = list.filter(c => !inactive(c)).concat(list.filter(inactive));
    const gone = rows.filter(inactive).length;
    count.textContent = `${rows.filter(c => c.state === 'valid').length} valid · ${rows.filter(c => c.online).length} online` + (gone ? ` · ${gone} revoked or expired` + (fold && !showInactive ? ' (hidden)' : '') : '');
    drawBulk();
    const more = hiddenCount ? h('button', { class: 'fold', onClick: () => { showInactive = !showInactive; draw(); } },
      showInactive ? 'Hide revoked and expired' : `Show ${hiddenCount} revoked or expired`) : null;
    if (!list.length) { show(h('div', { class: 'empty' }, rows.length ? (more ? 'No active clients' : 'No clients match') : 'No clients yet'), more); return; }
    const open = c => e => { if (!e.target.closest('button,a,input,label')) go('#/clients/' + enc(c)); };
    const nameBlock = c => h('div', { class: 'name-cell' }, h('a', { class: 'client-link', href: '#/clients/' + enc(c) }, h('span', { class: 'dot ' + (c.online ? 'ok' : 'off') }), c.name), c.note ? h('span', { class: 'sub' }, c.note) : null);
    if (phone.matches) {
      show(h('div', { class: 'client-cards' }, list.map(c => h('div', { class: 'client-card' + (inactive(c) ? ' inactive' : ''), onClick: open(c) },
        h('div', { class: 'cc-h' }, check(c), nameBlock(c), sendMenu(c, null, load), moreMenu(c)),
        h('div', { class: 'cc-b' }, channelChips(c), h('span', { class: 'small' }, activity(c))),
        h('div', { class: 'cc-b small' }, contactCell(c), accessCell(c), certCell(c)),
        h('div', { class: 'cc-t' }, trafficBox(c))))), more);
      return;
    }
    const th = (label, k, cls) => h('th', { class: (cls || '') + (k ? ' sortable' : '') + (sort.key === k ? ' sorted' + (sort.asc ? ' asc' : '') : ''), 'aria-sort': sort.key === k ? (sort.asc ? 'ascending' : 'descending') : null,
      onClick: k ? () => { sort = { key: k, asc: sort.key === k ? !sort.asc : k === 'name' }; remember(); draw(); } : null }, label);
    const pickAll = h('input', { type: 'checkbox', class: 'pick pick-all', 'aria-label': 'Select all shown', checked: list.length > 0 && list.every(c => selected.has(c.name)),
      onChange: e => { list.forEach(c => e.target.checked ? selected.add(c.name) : selected.delete(c.name)); draw(); } });
    show(h('div', { class: 'table-wrap' }, h('table', { class: 'tbl clients' },
      h('thead', null, h('tr', null, h('th', { class: 'pick-cell' }, pickAll), th('Client', 'name'), wide.matches ? th('Contact') : null, th('Channels'), th('Access'), th('Certificate', 'expires'), th('Last seen', 'seen'),
        th('Traffic', 'traffic'), h('th', { class: 'r' }, h('span', { class: 'sr-only' }, 'Actions')))),
      h('tbody', null, list.map(c => h('tr', { class: 'clickable' + (inactive(c) ? ' inactive' : '') + (selected.has(c.name) ? ' picked' : ''), onClick: open(c) },
        h('td', { class: 'pick-cell' }, check(c)),
        h('td', null, nameBlock(c), wide.matches ? null : contactCell(c)),
        wide.matches ? h('td', null, contactCell(c)) : null,
        h('td', null, channelChips(c)),
        h('td', null, accessCell(c)),
        h('td', { class: 'cert-cell' }, certCell(c)),
        h('td', { class: 'nowrap' }, activity(c)),
        h('td', { class: 'spark-cell' }, trafficBox(c)),
        h('td', { class: 'actions' }, sendMenu(c, null, load), moreMenu(c))))))), more);
  }
  async function load() {
    table.classList.add('loading');
    try { const r = await api(`/api/clients?${rangeQuery()}`); rows = r.clients; showPeriod(r); draw(); } catch (e) { toast(e.message, 'err'); }
    table.classList.remove('loading');
  }
  load();
  every(30000, load);
  return { onLive: live => {
    const on = onlineClients(live); let changed = false;
    const vpn = new Map(), relay = new Map();
    for (const x of (live && live.clients) || []) vpn.set(x.cn, (vpn.get(x.cn) || []).concat([x]));
    for (const x of (live && live.relay) || []) relay.set(x.client, x);
    rows.forEach(r => {
      const v = on.get(r.name), via = (v ? ['vpn', 'relay'].filter(k => v[k]) : []).concat((r.online_via || []).filter(k => k === 'xray'));
      const d = r.devices || {}, nv = (vpn.get(r.name) || []).length, nr = relay.has(r.name) ? relay.get(r.name).devices || 1 : 0;
      if (via.join() !== (r.online_via || []).join() || d.vpn !== nv || d.relay !== nr) {
        r.online = via.length > 0; r.online_via = via; r.devices = { ...d, vpn: nv, relay: nr };
        r.sessions_live = vpn.get(r.name) || []; r.relay_live = relay.get(r.name) || null; changed = true;
      }
    });
    if (changed) draw();
  } };
}

// What a new client can be sent, and how. The certificate is always issued; the chosen
// profiles are the ones delivered. Relay and Xray are offered only while they are set up.
const PROFILE_KINDS = [['openvpn', 'OpenVPN profile', 'OpenVPN Connect, any device'], ['relay', 'Apple relay', 'iPhone, iPad, Mac, no app'], ['xray', 'Xray link', 'Happ, INCY, v2RayTun']];
const DELIVERIES = [['telegram', 'Telegram bot', 'The client takes them in the bot'], ['link', 'One-time link', 'One link per profile, opens once'], ['email', 'Email', 'One-time links by email'], ['download', 'Download now', 'Files to this computer']];
const kindName = k => ({ openvpn: 'OpenVPN', relay: 'Apple relay', xray: 'Xray' }[k]);

async function newClientDialog(after) {
  if (!state.attention) await loadAttention();
  const svc = Object.fromEntries(((state.attention || {}).services || []).map(s => [s.key, s]));
  const offered = PROFILE_KINDS.filter(([k]) => k === 'openvpn' || (svc[k] && svc[k].up !== null));
  const botOn = !!svc.telegram && svc.telegram.detail !== 'off';
  const name = h('input', { class: 'input', placeholder: 'e.g. alice-laptop', pattern: '[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}', required: true, autofocus: true });
  const note = h('input', { class: 'input', placeholder: 'optional, only admins see it' });
  const days = h('input', { class: 'input', type: 'number', min: 1, max: 3650, placeholder: 'easy-rsa default' });
  const ip = h('input', { class: 'input' });
  const pass = h('input', { class: 'input', type: 'password', autocomplete: 'new-password', placeholder: 'optional' });
  const limit = h('input', { class: 'input', type: 'number', min: 0, max: 100, placeholder: 'Settings default' });
  const tfa = h('input', { type: 'checkbox' });
  const tgUser = h('input', { class: 'input', placeholder: '@username', autocomplete: 'off', spellcheck: 'false', required: true });
  const to = h('input', { class: 'input', type: 'email', placeholder: 'name@example.com', autocomplete: 'off', spellcheck: 'false', required: true });
  const hours = h('select', { class: 'input' }, [['24', '24 hours'], ['72', '3 days'], ['168', '7 days']].map(([v, l]) => h('option', { value: v, selected: v === '168' }, l)));
  let guest = false, via = botOn ? 'telegram' : 'link';
  const ticks = Object.fromEntries(offered.map(([k]) => [k, h('input', { type: 'checkbox', checked: k === 'openvpn', onChange: () => summarize() })]));
  const radios = (label, list, isOn, pick) => h('div', { class: 'choice big', role: 'radiogroup', 'aria-label': label }, list.map(([v, title, hint, disabled]) =>
    h('button', { type: 'button', role: 'radio', 'aria-checked': String(isOn(v)), class: isOn(v) ? 'active' : '', disabled: !!disabled, onClick: () => pick(v), 'aria-label': title, 'aria-describedby': 'hint-' + (++fieldNumber) },
      h('b', null, title), h('span', { class: 'small muted', id: 'hint-' + fieldNumber }, hint))));
  const accessBox = h('div'), viaBox = h('div'), viaDetail = h('div', { class: 'form' }), summary = h('p', { class: 'small summary-line', 'aria-live': 'polite' });
  const picked = () => offered.map(([k]) => k).filter(k => ticks[k].checked);
  function summarize() {
    const kinds = picked().map(kindName).join(' + '), who = `${name.value.trim() || 'the client'} ${guest ? 'as a guest' : 'with full access'}`;
    summary.textContent = via !== 'telegram' && !kinds ? 'Choose at least one profile.'
      : `Creates ${who}` + ({ telegram: ` and links Telegram ${tgUser.value.trim() || '@…'}.`,
        link: ` and makes one-time links for ${kinds}, valid ${hours.selectedOptions[0].textContent}.`,
        email: ` and emails one-time links for ${kinds} to ${to.value.trim() || '…'}.`,
        download: ` and offers ${kinds} for download.` }[via]);
  }
  function draw() {
    accessBox.replaceChildren(radios('Access', [[false, 'Full', 'Internet, LAN and this server'], [true, 'Guest', 'Internet only']], g => g === guest, g => { guest = g; draw(); }));
    ip.disabled = guest;
    if (guest) ip.value = '';
    ip.placeholder = guest ? 'guest address per device' : 'optional, dynamic if empty';
    viaBox.replaceChildren(radios('Delivery', DELIVERIES.map(([v, t, hint]) => [v, t, v === 'telegram' && !botOn ? 'Bot off (.env)' : hint, v === 'telegram' && !botOn]), v => v === via, v => { via = v; draw(); }));
    viaDetail.replaceChildren(...({ telegram: [field('Telegram username', tgUser, 'Only this account gets answers.')], link: [field('Links valid for', hours)],
      email: [field('Email address', to), field('Links valid for', hours)], download: [] }[via]));
    summarize();
  }
  [name, tgUser, to, hours].forEach(i => i.addEventListener('input', summarize));
  draw();
  const body = h('div', { class: 'new-client' },
    h('div', { class: 'form' },
      field('Name', name, 'Letters, digits and _ . @ -. Becomes the certificate name.'), field('Note', note),
      h('div', { class: 'field' }, h('span', { class: 'label' }, 'Access'), accessBox),
      h('div', { class: 'field' }, h('span', { class: 'label' }, 'Send these profiles'),
        h('div', { class: 'check-list' }, offered.map(([k, title, hint]) => h('label', { class: 'check-card' }, ticks[k], h('span', null, h('b', null, title), h('span', { class: 'small muted' }, hint))))),
        h('div', { class: 'help' }, 'The certificate is always issued. Relay and Xray use it too.')),
      h('details', { class: 'advanced' }, h('summary', null, 'Advanced: validity, passphrase, 2FA, static IP' + (offered.length > 1 ? ', config limit' : '')),
        h('div', { class: 'form cols' }, field('Validity (days)', days), field('Static IP', ip),
          field('Key passphrase', pass, 'Encrypts the key in the profile'),
          offered.length > 1 ? field('Config limit', limit, 'Relay and Xray devices together') : null,
          h('label', { class: 'check full' }, tfa, 'Require a TOTP code (2FA)')))),
    h('div', { class: 'deliver-side' }, h('span', { class: 'label' }, 'Delivery'), viaBox, viaDetail, summary));
  let busy = false;
  const done = await dialog({ title: 'New client', wide: true, body, buttons: [{ label: 'Cancel', value: null }, { label: 'Create and send', cls: 'primary', onClick: async () => {
    if (busy) return false;
    const kinds = picked();
    // Everything that can be checked here is checked before the client exists.
    for (const input of [name, days, limit].concat(via === 'telegram' ? [tgUser] : via === 'email' ? [to] : [])) {
      if (!input.checkValidity()) { input.closest('details')?.setAttribute('open', ''); input.reportValidity(); return false; }
    }
    if (via !== 'telegram' && !kinds.length) { toast('Choose at least one profile', 'err'); return false; }
    busy = true;
    let r;
    try { r = await api('/api/clients', { method: 'POST', body: { name: name.value.trim(), days: days.value ? Number(days.value) : null, passphrase: pass.value || null, static_ip: ip.value.trim() || null, guest, tfa: tfa.checked, note: note.value } }); }
    catch (e) { busy = false; toast(e.message, 'err'); return false; }
    // From here the client exists: whatever fails is reported, never retried with a second create.
    const c = r.client, enc = encodeURIComponent(c.name), failed = [], links = [];
    try { after && after(); } catch (_) {}
    if (limit.value !== '') {
      try { await api(`/api/clients/${enc}/config-limit`, { method: 'PUT', body: { limit: Number(limit.value) } }); } catch (e) { failed.push('config limit: ' + e.message); }
    }
    const send = kinds.filter(k => k === 'openvpn' || c[k + '_available']);
    kinds.filter(k => !send.includes(k)).forEach(k => failed.push(kindName(k) + ': not available'));
    if (via === 'telegram') {
      try { await api(`/api/clients/${enc}/telegram`, { method: 'PUT', body: { username: tgUser.value } }); } catch (e) { failed.push('Telegram: ' + e.message); }
    } else if (via === 'link') {
      for (const kind of send) {
        try { links.push(await api(`/api/clients/${enc}/share`, { method: 'POST', body: { hours: Number(hours.value), kind } })); } catch (e) { failed.push(`${kindName(kind)} link: ${e.message}`); }
      }
    } else if (via === 'email' && send.length) {
      try { const m = await api(`/api/clients/${enc}/email`, { method: 'POST', body: { to: to.value.trim(), kinds: send, hours: Number(hours.value) } }); m.skipped.forEach(x => failed.push(`${kindName(x.kind) || x.kind} by email: ${x.reason}`)); }
      catch (e) { failed.push('Email: ' + e.message); }
    }
    return { c, failed, links, send, tfa_uri: r.tfa_uri };
  } }] });
  if (!done) return;
  const { c, failed, links, send } = done;
  if (failed.length) { toast(`${c.name} created. Failed: ${failed.join('; ')}`, 'err'); go('#/clients/' + encodeURIComponent(c.name)); }
  else toast(`${c.name} created` + ({ telegram: ', Telegram linked', email: ', email sent' }[via] || ''), 'ok');
  if (done.tfa_uri) await tfaDialog(c.name, done.tfa_uri);
  if ((via === 'link' && links.length) || (via === 'download' && send.length)) createdDialog(c, via, links, send);
}
// After "Create and send": the one-time links, or a button for each file (one click each, so the
// browser allows every download).
function createdDialog(c, via, links, kinds) {
  const enc = encodeURIComponent(c.name);
  const newKey = () => xrayLinkDialog(c.name);
  const body = via === 'link'
    ? h('div', { class: 'stack' }, links.map(r => h('div', { class: 'stack', style: 'gap:8px' }, h('b', null, kindName(r.kind)), ...shareResult(r))))
    : h('div', { class: 'stack', style: 'gap:10px' }, h('p', { style: 'margin:0' }, 'Download:'), h('div', { class: 'deliver' }, kinds.map(k =>
      k === 'openvpn' ? h('a', { class: 'btn', href: `/api/clients/${enc}/ovpn`, download: c.name + '.ovpn' }, icon('download'), 'OpenVPN profile')
        : k === 'relay' ? relayButton(c) : h('button', { class: 'btn', onClick: newKey }, 'Xray link'))));
  return dialog({ title: 'Created · ' + c.name, wide: via === 'link', body, buttons: [
    { label: 'Open client page', onClick: () => { go('#/clients/' + enc); return true; } }, { label: 'Done', cls: 'primary', value: true }] });
}
function tfaDialog(name, uri) {
  const img = h('img', { src: `/api/clients/${encodeURIComponent(name)}/tfa/qr.svg?t=${Date.now()}`, alt: 'TOTP enrolment QR code' });
  return dialog({ title: `Two-factor setup · ${name}`, body: h('div', { class: 'qr' }, h('div', { class: 'code' }, img),
    h('div', { class: 'stack', style: 'flex:1;min-width:220px;gap:8px' },
      h('p', { style: 'margin:0' }, 'Scan the code with an authenticator app. To connect, the username is the client name and the password is the current 6-digit code.'),
      h('div', { class: 'uri mono muted' }, uri))), buttons: [{ label: 'Done', cls: 'primary', value: true }] });
}

/* -------------------------------------------------------- client detail */
const CLIENT_TABS = [['overview', 'Overview'], ['traffic', 'Traffic'], ['sessions', 'Sessions'], ['relay', 'Relay flows'], ['history', 'History']];
// A dialog with one number: the configs (relay devices and Xray devices) this client may hold.
async function configLimitDialog(name, info, after) {
  const own = h('input', { class: 'input', type: 'number', min: 0, max: 100, placeholder: String(info.default_limit), value: info.own_limit === null ? '' : info.own_limit });
  dialog({ title: 'Config limit · ' + name, body: h('div', { class: 'form' }, field('Configs for this client', own, `Relay and Xray devices together. ${info.used} in use. Empty: default (${info.default_limit}).`)),
    buttons: [{ label: 'Cancel', value: null }, { label: 'Save', cls: 'primary', onClick: async () => {
      try { await api(`/api/clients/${encodeURIComponent(name)}/config-limit`, { method: 'PUT', body: { limit: own.value === '' ? null : Number(own.value) } }); toast('Saved', 'ok'); after(); return true; }
      catch (e) { toast(e.message, 'err'); return false; } } }] });
}
// One row of a definition-like list in the right rail: label, value, an optional button.
function railRow(label, value, button) { return h('div', { class: 'rail-row' }, h('span', { class: 'muted' }, label), h('span', { class: 'rail-val' }, value), button || null); }

function clientDetailView(el) {
  const name = state.route.param, enc = encodeURIComponent(name);
  let c = null, devices = null, tab = CLIENT_TABS.some(t => t[0] === state.route.sub) ? state.route.sub : 'overview';
  const head = h('div', { class: 'client-head' });
  const tabsEl = h('div', { class: 'tabs client-tabs', role: 'tablist', 'aria-label': 'Client sections' });
  const panes = {}, built = {};
  for (const [id] of CLIENT_TABS) panes[id] = h('div', { class: 'stack', role: 'tabpanel', id: 'pane-' + id, hidden: true });
  const rail = h('aside', { class: 'client-rail stack', 'aria-label': 'Actions' });
  const main = h('div', { class: 'client-main' }, tabsEl, Object.values(panes));
  el.append(h('a', { class: 'back-link small', href: '#/clients' }, '← Clients'), head, h('div', { class: 'client-layout' }, main, rail));
  const act = (label, fn, cls) => h('button', { class: 'btn ' + (cls || ''), onClick: fn }, label);
  const call = async (path, opts, ok) => { await withToast(api(`/api/clients/${enc}${path}`, opts), ok); load(); };

  // -- actions, each with the confirmation it always had ------------------------------
  const disconnect = async () => { if (await confirmDialog('Disconnect', `Disconnect all sessions of ${name}?`, 'Disconnect', true)) await withToast(api(`/api/clients/${enc}/disconnect`, { method: 'POST', body: {} }), 'Disconnected'); };
  const renew = async () => { if (await confirmDialog('Renew certificate', 'New certificate, same key. The old one stays valid until you revoke it.', 'Renew')) { await call('/renew', { method: 'POST', body: {} }, 'Certificate renewed'); return true; } return false; };
  const setGuest = async g => {
    if (c.guest === g) return;
    const text = g ? `${name} gets internet only: no LAN, no server, no other clients.` : `${name} gets internet, LAN and this server.`;
    if (await confirmDialog(g ? 'Make guest' : 'Give full access', text + ' OpenVPN devices reconnect now. The relay follows within seconds.', g ? 'Make guest' : 'Give full access'))
      await call('/access', { method: 'PUT', body: { guest: g } }, 'Access changed');
  };
  const enable2fa = async () => {
    if (await confirmDialog('Enable two-factor authentication', 'Makes a new TOTP secret and adds "auth-user-pass" to the profile. Send the profile again. 2FA is checked only when the OpenVPN page enforces it.', 'Enable')) {
      const r = await withToast(api(`/api/clients/${enc}/tfa`, { method: 'POST', body: { enabled: true } }), '2FA enabled'); tfaDialog(name, r.tfa_uri); load();
    } };
  const disable2fa = async () => { if (await confirmDialog('Disable 2FA', `Remove the TOTP secret of ${name}?`, 'Disable', true)) await call('/tfa', { method: 'POST', body: { enabled: false } }, '2FA disabled'); };
  const suspend = async () => {
    if (c.suspended || await confirmDialog('Suspend', `${name} loses access now on OpenVPN, the relay and Xray. Profiles and keys stay, so resuming needs nothing on the devices.`, 'Suspend', true))
      await call('/suspend', { method: 'PUT', body: { suspended: !c.suspended } }, c.suspended ? 'Resumed' : 'Suspended');
  };
  const revokeRelay = async () => { if (await confirmDialog('Revoke relay access', 'Installed relay profiles stop working. A new profile gives access again.', 'Revoke', true)) await call('/relay', { method: 'DELETE' }, 'Relay access revoked'); };
  const revokePrevious = async () => { if (await confirmDialog('Revoke previous certificate', 'The old certificate goes on the CRL. The client must already use the new profile.', 'Revoke', true)) await call('/revoke-previous', { method: 'POST' }, 'Previous certificate revoked'); };
  const revoke = async () => { if (await confirmDialog('Revoke certificate', `${name} is disconnected and cannot connect again. This cannot be undone.`, 'Revoke', true)) await call('/revoke', { method: 'POST', body: {} }, 'Certificate revoked'); };
  const remove = async () => { if (await confirmDelete([c])) { await withToast(api(`/api/clients/${enc}`, { method: 'DELETE' }), 'Client deleted'); go('#/clients'); } };
  const showXrayLink = () => xrayLinkDialog(name, loadDevices);

  // -- header -----------------------------------------------------------------------
  function drawHead() {
    const valid = c.state === 'valid', soon = valid && c.days_left !== null && c.days_left < 30;
    const via = (c.online_via || []).map(k => ({ vpn: 'OpenVPN', relay: 'relay', xray: 'Xray' }[k])).join(' + ');
    const t = telegramState(c.telegram);
    const pills = [
      c.online ? h('span', { class: 'badge online' }, 'online ' + via + (c.online_since ? ', ' + fmtDur(Date.now() / 1000 - c.online_since) : '')) : null,
      valid ? h('span', { class: 'badge ' + (soon ? 'expiring' : 'valid') }, c.days_left !== null ? `${fmtDays(c.days_left)} left` : 'valid') : h('span', { class: 'badge ' + c.state }, c.state),
      c.tfa ? h('span', { class: 'badge plain' }, '2FA') : null,
      c.suspended ? h('span', { class: 'badge expiring' }, 'suspended') : null,
      c.guest ? h('span', { class: 'badge plain' }, 'guest') : null,
      c.previous ? h('span', { class: 'badge plain', title: 'The previous certificate is still valid' }, 'renewed') : null,
      valid ? h('span', { class: 'badge ' + t.badge, title: t.title }, t.dot === 'off' ? t.text : `Telegram ${t.text}${t.dot === 'soon' ? ' · not linked' : ''}`) : null];
    const meta = [c.note || null, c.total.first_seen ? 'first seen ' + fmtDate(c.total.first_seen) : 'never connected',
      c.email ? 'emailed to ' + c.email : null,
      c.static_ip ? 'static ' + c.static_ip : null].filter(Boolean).join(' · ');
    const primary = !valid ? act('Delete client…', remove, 'danger') : soon && !c.previous
      ? h('button', { class: 'btn primary', onClick: async () => { if (await renew()) shareDialog(name, c.relay_available, c.xray_available); } }, 'Renew and resend')
      : sendMenu(c, 'primary', load);
    head.replaceChildren(h('div', { class: 'avatar', 'aria-hidden': 'true' }, name.slice(0, 1).toUpperCase()),
      h('div', { class: 'client-title' }, h('div', { class: 'row client-title-row' }, h('h1', null, name), ...pills.filter(Boolean)), h('span', { class: 'small muted' }, meta)),
      h('div', { class: 'spacer' }), ...[c.online ? act('Disconnect', disconnect) : null, primary].filter(Boolean));
  }
  // -- tabs ---------------------------------------------------------------------------
  function drawTabs() {
    tabsEl.replaceChildren(...CLIENT_TABS.map(([id, label]) => h('a', { role: 'tab', href: `#/clients/${enc}/${id}`, class: id === tab ? 'active' : '', 'aria-selected': String(id === tab), 'aria-controls': 'pane-' + id },
      label, id === 'sessions' && c ? h('span', { class: 'n' }, ' ' + fmtNum(c.total.sessions)) : null)));
    for (const [id] of CLIENT_TABS) panes[id].hidden = id !== tab;
    if (!built[tab] && c) build(tab);
  }
  function build(id) {
    built[id] = true;
    const t = c.total;
    if (id === 'overview') {
      panes.overview.replaceChildren(
        h('div', { class: 'grid kpi three' },
          tile('Download, total', fmtBytes(t.bytes_out), splitText(t, 'out')), tile('Upload, total', fmtBytes(t.bytes_in), splitText(t, 'in')),
          tile('Sessions', fmtNum(t.sessions), `OpenVPN ${fmtNum(t.vpn_visits)} · relay ${fmtNum(t.relay_sessions)} · rejected ${fmtNum(c.rejections.reduce((n, r) => n + r.count, 0))}`)),
        devicesBox, activityBox, noteCard());
      loadActivity();
    } else if (id === 'traffic') {
      let src = 'all';
      const dailyEl = h('div');
      const opts = () => ({ ts: c.daily.map(p => p.ts), series: [{ label: 'Download', cls: 's1', values: c.daily.map(p => trafficOf(p, 'out', src)) }, { label: 'Upload', cls: 's2', values: c.daily.map(p => trafficOf(p, 'in', src)) }], fmtY: v => fmtBytes(v, 0), fmtX: fmtDate, fmtXFull: fmtDate, height: 240, aria: 'Daily traffic' });
      let chart = null;
      const seg = h('div', { class: 'chips', role: 'group', 'aria-label': 'Traffic source' }, SOURCES.map(([v, label]) => h('button', { class: 'chip-btn' + (v === src ? ' active' : ''), 'aria-pressed': String(v === src),
        onClick: e => { src = v; seg.querySelectorAll('button').forEach(b => { b.classList.toggle('active', b === e.currentTarget); b.setAttribute('aria-pressed', String(b === e.currentTarget)); }); chart.update(opts()); } }, label)));
      const sections = sectionsCard(`/api/clients/${enc}/sections`, { period: true });
      panes.traffic.replaceChildren(h('section', { class: 'card' }, h('div', { class: 'card-h' }, h('h2', null, 'Traffic, 30 days'), seg), h('div', { class: 'card-b' }, dailyEl)), sections.card);
      chart = lineChart(dailyEl, opts());
      sections.load();
    } else if (id === 'sessions') {
      panes.sessions.replaceChildren(card('Last 100 sessions', sessionsTable(c.sessions, false), h('a', { class: 'btn sm', href: '#/sessions/' + enc }, 'All sessions')),
        c.rejections.length ? card('Rejected connections, 30 days', rejectionsTable(c.rejections, false)) : '');
    } else if (id === 'relay') {
      panes.relay.replaceChildren(relayFlowsCard(name));
    } else if (id === 'history') {
      const cert = c.cert, kv = pairs => h('dl', { class: 'kv' }, pairs.filter(Boolean).map(([k, v]) => [h('dt', null, k), h('dd', null, v)]));
      const events = h('div', null, h('div', { class: 'empty' }, 'Loading…'));
      panes.history.replaceChildren(card('Audit log', events), card('Certificate', kv([
        ['Status', h('span', null, h('span', { class: 'badge ' + cert.state }, cert.state), cert.reason ? ' · ' + cert.reason : '')],
        ['Serial', h('span', { class: 'mono small' }, cert.serial)],
        ['Valid from', fmtDateTime(cert.not_before)], ['Expires', fmtDateTime(cert.not_after)],
        cert.revoked_at ? ['Revoked', fmtDateTime(cert.revoked_at)] : null,
        ['Fingerprint', h('span', { class: 'mono small' }, cert.fingerprint)],
        c.previous ? ['Previous cert', `serial ${c.previous.serial.slice(0, 16)}… valid until ${fmtDate(c.previous.not_after)}`] : null,
        c.history.length ? ['Earlier', plural(c.history.length, 'revoked certificate')] : null])));
      api(`/api/events?limit=200&name=${enc}`).then(r => events.replaceChildren(eventsTable(r.events, false)), e => events.replaceChildren(h('div', { class: 'empty' }, e.message)));
    }
  }
  // -- overview tab parts ---------------------------------------------------------------
  const devicesBox = h('section', { class: 'card' });
  const activityBox = h('section', { class: 'card' });
  const STATE = { active: 'installed', waiting: 'not installed', revoked: 'revoked' };
  async function loadDevices() {
    try { devices = await api(`/api/clients/${enc}/relay-devices`); } catch (e) { devicesBox.replaceChildren(h('div', { class: 'card-b small muted' }, e.message)); return; }
    drawRail();
    const r = devices, liveVpn = (c.devices || {}).vpn || 0;
    const row = (kind, title, info, stateText, on, buttons) => h('li', { class: 'device' }, h('span', { class: 'chip' + (on ? ' live' : '') }, kind),
      h('div', { class: 'device-text' }, h('b', null, title), info ? h('span', { class: 'small muted' }, info) : null),
      h('span', { class: 'small ' + (on ? 'good-text' : 'muted') }, on ? [h('span', { class: 'dot ok' }), ' ', stateText] : stateText), h('span', { class: 'device-actions' }, buttons));
    const rows = [];
    if (c.state === 'valid') rows.push(row('OpenVPN', 'Profile (any device)', c.total.last_seen ? 'last used ' + fmtAgo(c.total.last_seen) : 'never used',
      liveVpn ? `${liveVpn} connected` : 'idle', !!liveVpn, h('button', { class: 'btn sm', onClick: () => shareDialog(name, c.relay_available, c.xray_available, 'openvpn') }, 'Resend')));
    for (const d of r.devices.filter(d => d.state !== 'expired')) rows.push(row('Relay', d.id, `since ${fmtDate(d.enrolled_at || d.created_at)} · seen ${d.last_seen ? fmtAgo(d.last_seen) : 'never'}`,
      STATE[d.state] || d.state, d.state === 'active' && (c.devices || {}).relay > 0,
      d.state === 'active' || d.state === 'waiting' ? h('button', { class: 'btn sm danger', onClick: async () => {
        if (await confirmDialog('Remove device', `The relay stops working on ${name}'s device ${d.id}.`, 'Remove', true)) {
          await withToast(api(`/api/clients/${enc}/relay-devices/${encodeURIComponent(d.id)}`, { method: 'DELETE' }), 'Device removed'); loadDevices();
        } } }, 'Remove') : null));
    if (r.xray && c.state === 'valid') {
      const n = r.xray_keys.filter(k => k.device).length;
      rows.push(row('Xray', 'Link (Happ, INCY, v2RayTun)', n ? `added on ${plural(n, 'device')}` : 'not added yet', 'any device', false,
        h('button', { class: 'btn sm', onClick: showXrayLink }, 'Show')));
    }
    for (const k of r.xray_keys) rows.push(row('Xray', k.label || (k.device ? 'Device' : 'Single key'),
      `${k.device ? 'added' : 'issued'} ${fmtDate(k.created_at)}` + (k.last_seen ? ` · updated ${fmtAgo(k.last_seen)}` : ''), k.online ? 'connected' : k.online === null ? 'unknown' : 'idle', !!k.online, [
      k.device ? null : h('button', { class: 'btn sm', onClick: async () => { try { xrayKeyDialog(name, await api(`/api/clients/${enc}/xray-keys/${encodeURIComponent(k.id)}`)); } catch (e) { toast(e.message, 'err'); } } }, 'Show'),
      h('button', { class: 'btn sm danger', onClick: async () => {
        if (await confirmDialog(k.device ? 'Remove device' : 'Remove Xray key', k.device
          ? 'Xray stops on this device now. The link changes, so this device cannot add itself again. Other devices keep working.' : `The key ${k.id} stops working.`, 'Remove', true)) {
          await withToast(api(`/api/clients/${enc}/xray-keys/${encodeURIComponent(k.id)}`, { method: 'DELETE' }), k.device ? 'Device removed' : 'Key removed'); loadDevices();
        } } }, 'Remove')]));
    if (r.shared) rows.push(row('Relay', 'Unbound profiles', 'shared credential, any device', 'active', false,
      h('button', { class: 'btn sm danger', onClick: async () => {
        if (await confirmDialog('Revoke unbound profiles', `${name}'s unbound relay profiles stop working. Device-bound profiles keep working.`, 'Revoke', true)) {
          await withToast(api(`/api/clients/${enc}/relay-shared`, { method: 'DELETE' }), 'Unbound profiles revoked'); loadDevices();
        } } }, 'Revoke')));
    devicesBox.replaceChildren(h('div', { class: 'card-h' }, h('h2', null, 'Devices and keys'), h('span', { class: 'small muted' }, `${r.used} of ${r.limit} used`)),
      h('div', { class: 'card-b' }, rows.length ? h('ul', { class: 'devices-list' }, rows) : h('div', { class: 'empty' }, 'No profiles or keys'),
        r.bound || !c.relay_available ? null : h('p', { class: 'small muted card-note' }, 'New relay profiles are not bound to a device and not counted (Relay → Settings).')));
  }
  async function loadActivity() {
    activityBox.replaceChildren(h('div', { class: 'card-h' }, h('h2', null, 'Recent activity'), h('a', { class: 'btn sm ghost', href: `#/clients/${enc}/history` }, 'History →')),
      h('div', { class: 'card-b' }, h('div', { class: 'small muted' }, 'Loading…')));
    try {
      const r = await api(`/api/events?limit=6&name=${enc}`);
      activityBox.lastChild.replaceChildren(r.events.length ? h('ul', { class: 'activity-list' }, r.events.map(e => h('li', null,
        h('span', { class: 'mono small muted' }, fmtDateTime(e.ts)), h('span', null, e.kind.replace(/_/g, ' '), e.actor ? h('span', { class: 'muted' }, ' · ' + e.actor) : null, e.detail ? h('span', { class: 'muted' }, ' · ' + e.detail) : null))))
        : h('div', { class: 'empty' }, 'No events'));
    } catch (e) { activityBox.lastChild.replaceChildren(h('div', { class: 'small muted' }, e.message)); }
  }
  function noteCard() {
    const noteIn = h('textarea', { class: 'input note-input', placeholder: 'Note', 'aria-label': 'Note' }, c.note || '');
    return card('Note', h('div', { class: 'stack note-box' }, noteIn, h('div', null, h('button', { class: 'btn sm', onClick: () => withToast(api(`/api/clients/${enc}/note`, { method: 'PUT', body: { note: noteIn.value } }), 'Note saved') }, 'Save note'))));
  }
  // -- right rail -----------------------------------------------------------------------
  let sendKind = 'openvpn';
  function drawRail() {
    const valid = c.state === 'valid';
    const kinds = [['openvpn', 'OpenVPN', '.ovpn', true], ['relay', 'Apple relay', '.mobileconfig', c.relay_available], ['xray', 'Xray', 'one link', c.xray_available]].filter(k => k[3]);
    if (!kinds.some(k => k[0] === sendKind)) sendKind = 'openvpn';
    const kindSeg = h('div', { class: 'choice', role: 'radiogroup', 'aria-label': 'Profile' }, kinds.map(([v, label, sub]) =>
      h('button', { role: 'radio', 'aria-checked': String(v === sendKind), class: v === sendKind ? 'active' : '', disabled: !valid, onClick: () => { sendKind = v; drawRail(); } }, h('b', null, label), h('span', { class: 'small muted' }, sub))));
    const download = () => {
      if (sendKind === 'xray') return showXrayLink();
      if (sendKind === 'relay') return relayButton(c).click();
      const a = h('a', { href: `/api/clients/${enc}/ovpn`, download: name + '.ovpn', hidden: true }); document.body.append(a); a.click(); a.remove();
    };
    const tfaRow = c.tfa
      ? railRow('Two-factor', 'On', h('span', { class: 'row rail-btns' }, act('QR', () => tfaDialog(name, c.tfa_uri), 'sm'), act('Turn off', disable2fa, 'sm')))
      : railRow('Two-factor', 'Off', valid ? act('Turn on', enable2fa, 'sm') : null);
    const soon = valid && c.days_left !== null && c.days_left < 30;
    const span = c.cert && c.cert.not_before && c.expires ? c.expires - c.cert.not_before : 365 * 86400;
    const fill = h('i'); fill.style.setProperty('--w', Math.max(3, Math.min(100, (c.days_left || 0) * 86400 / span * 100)).toFixed(1) + '%');
    rail.replaceChildren(...[
      valid ? card('Send a profile', h('div', { class: 'stack rail-stack' }, kindSeg,
        h('span', { class: 'small muted' }, sendKind === 'xray' ? 'One link for all devices of the client.' : 'Deliver by:'),
        h('div', { class: 'deliver' },
          act(sendKind === 'xray' ? 'Show link' : 'Download', download, 'sm'), act('One-time link', () => shareDialog(name, c.relay_available, c.xray_available, sendKind), 'sm'),
          c.suspended ? null : act('Email', () => emailDialog(name, c.relay_available, c.xray_available, sendKind), 'sm'),
          act('Telegram', () => telegramDialog(name).then(load), 'sm')))) : null,
      card('Access', h('div', { class: 'stack rail-stack' },
        h('div', { class: 'seg seg-full', role: 'group', 'aria-label': 'Access level' }, [['Full', false], ['Guest', true]].map(([label, g]) =>
          h('button', { class: c.guest === g ? 'active' : '', 'aria-pressed': String(c.guest === g), disabled: !valid, onClick: () => setGuest(g) }, label))),
        h('span', { class: 'small muted' }, c.guest ? 'Internet only: no LAN, no server, no other clients.' : 'Internet, LAN and this server.'),
        h('div', { class: 'rail-rows' },
          railRow('Static IP', c.guest ? 'guest address per device' : c.static_ip || 'dynamic', valid && !c.guest ? act('Set', () => staticIpDialog(c, load), 'sm') : null),
          tfaRow,
          railRow('Config limit', devices ? `${devices.used} of ${devices.limit}` : '…', valid && devices ? act('Change', () => configLimitDialog(name, devices, loadDevices), 'sm') : null)))),
      card('Certificate', h('div', { class: 'stack rail-stack' },
        railRow('Expires', c.expires ? `${fmtDate(c.expires)}${valid && c.days_left !== null ? ' · ' + fmtDays(c.days_left) : ''}` : '—'),
        valid ? h('span', { class: 'cert' + (soon ? ' soon' : '') }, h('span', { class: 'cert-bar' }, fill)) : null,
        c.previous ? h('span', { class: 'small muted' }, `The old certificate stays valid until ${fmtDate(c.previous.not_after)}. Revoke it once the new profile is in use.`) : null,
        h('div', { class: 'row' }, c.state !== 'revoked' && !c.previous ? act('Renew', renew, 'sm') : null, c.previous ? act('Revoke previous certificate', revokePrevious, 'sm danger') : null))),
      h('details', { class: 'card danger-zone' }, h('summary', null, 'Danger zone'), h('div', { class: 'stack rail-stack' },
        valid ? act(c.suspended ? 'Resume' : 'Suspend…', suspend, 'sm') : null,
        c.relay_available ? act('Revoke relay access', revokeRelay, 'sm danger') : null,
        c.state !== 'revoked' ? act('Revoke certificate…', revoke, 'sm danger') : null,
        act('Delete client…', remove, 'sm danger')))].filter(Boolean));
  }

  async function load() {
    main.classList.add('loading');
    try { c = await api(`/api/clients/${enc}?tz=${TZ}`); } catch (e) { toast(e.message, 'err'); main.replaceChildren(h('div', { class: 'empty' }, e.message)); return; }
    for (const id of Object.keys(built)) if (id !== 'relay') delete built[id];     // the relay log keeps its own refresh
    drawHead(); drawRail(); drawTabs();
    loadDevices();      // the Overview's list and the rail's config limit
    main.classList.remove('loading');
  }
  load();
  return {
    onRoute: route => { tab = CLIENT_TABS.some(t => t[0] === route.sub) ? route.sub : 'overview'; if (c) drawTabs(); },
    onLive: live => { if (!c) return; const v = onlineClients(live).get(name), via = v ? ['vpn', 'relay'].filter(k => v[k]) : []; if (via.join() !== (c.online_via || []).filter(k => k !== 'xray').join()) load(); },
  };
}
// The client's one Xray link: every device adds the same one and gets a key of its own.
async function xrayLinkDialog(name, after) {
  const path = `/api/clients/${encodeURIComponent(name)}`, box = h('div', { class: 'stack', style: 'gap:10px' });
  let r;
  const load = async renew => { r = await api(path + '/xray-link', { method: 'POST', body: { renew } }); draw(); };
  const draw = () => setChildren(box,
    h('textarea', { class: 'input mono', readonly: true, rows: 2, style: 'min-height:0', 'aria-label': 'Xray link', onFocus: e => e.target.select() }, r.url),
    h('div', { class: 'qr' }, h('div', { class: 'code' }, h('img', { src: 'data:image/svg+xml;base64,' + btoa(r.qr_svg), alt: 'QR code of the link' }))),
    h('p', { class: 'small muted', style: 'margin:0' }, 'Add it once in Happ, INCY or v2RayTun. The app shows every protocol. Each device takes one config. Internet only, no LAN.'),
    r.public ? null : warnings(['No website hostname in Settings → Public addresses or OVPN_PROFILE_BASE_URL. The link works only where this admin address is reachable.']),
    h('div', { class: 'row' },
      h('button', { class: 'btn sm', onClick: async () => {
        if (!await confirmDialog('New link', 'The old link adds no new devices. Devices that have it keep working.', 'Make new link')) return;
        try { await load(true); toast('New link made', 'ok'); } catch (e) { toast(e.message, 'err'); }
      } }, 'New link'),
      h('button', { class: 'btn sm', title: 'For an app that sends no device ID', onClick: async () => {
        try { xrayKeyDialog(name, await api(path + '/xray-keys', { method: 'POST', body: {} })); if (after) after(); } catch (e) { toast(e.message, 'err'); }
      } }, 'Single key for another app')));
  try { await load(false); } catch (e) { toast(e.message, 'err'); return; }
  dialog({ title: `Xray link · ${name}`, body: box,
    buttons: [{ label: 'Copy', onClick: () => { navigator.clipboard.writeText(r.url).then(() => toast('Link copied', 'ok'), () => toast('Copying needs HTTPS. Select the link instead.', 'err')); return false; } }, { label: 'Done', cls: 'primary', value: true }] });
}
function xrayKeyDialog(name, r) {
  const box = h('div', { class: 'code' }, h('img', { src: 'data:image/svg+xml;base64,' + btoa(r.qr_svg), alt: 'QR code of the key' }));
  dialog({ title: `Xray key · ${name}`, body: h('div', { class: 'stack', style: 'gap:10px' },
    h('textarea', { class: 'input mono', readonly: true, rows: 5, 'aria-label': 'Xray key', onFocus: e => e.target.select() }, r.link),
    h('div', { class: 'qr' }, box),
    h('p', { class: 'small muted', style: 'margin:0' }, 'For one device, one protocol. Internet only, no LAN.')),
    buttons: [{ label: 'Copy', onClick: async () => { await navigator.clipboard.writeText(r.link); toast('Key copied', 'ok'); return false; } }, { label: 'Done', cls: 'primary', value: true }] });
}
// The client's Apple relay connections: the open ones, then the saved log with its destinations.
function relayFlowsCard(name) {
  const LIMIT = 25;
  let offset = 0, q = '', loading = false;
  const live = h('div'), table = h('div'), pager = h('div', { class: 'row', style: 'justify-content:flex-end;padding-top:10px' });
  const note = h('p', { class: 'small muted', style: 'margin:10px 0 0' });
  const search = h('input', { class: 'input search', placeholder: 'Filter by destination', 'aria-label': 'Filter relay connections by destination', onChange: e => { q = e.target.value.trim(); offset = 0; load(); } });
  const reason = value => (value || '').replace(/_/g, ' ');
  const rowsTable = (rows, open) => h('div', { class: 'table-wrap' }, h('table', { class: 'tbl' },
    h('thead', null, h('tr', null, [open ? 'Opened' : 'Ended', 'Protocol', 'Destination', 'Result', 'Duration'].map(t => h('th', null, t)), h('th', { class: 'r' }, 'Download'), h('th', { class: 'r' }, 'Upload'))),
    h('tbody', null, rows.map(r => h('tr', null,
      h('td', { class: 'num nowrap' }, fmtDateTime(r.ts)),
      h('td', { class: 'small' }, r.protocol || '—', r.transport ? h('span', { class: 'muted' }, ' · ' + ({ http2: 'h2', http3: 'h3' }[r.transport] || r.transport)) : null),
      h('td', { class: 'mono small' }, r.target || '—'),
      h('td', { class: 'small' }, open ? h('span', { class: 'good-text' }, h('span', { class: 'dot-live' }), 'open') : r.kind === 'closed' && r.reason === 'connection_closed' ? 'ok' : [r.kind === 'closed' ? 'ended' : r.kind, h('span', { class: 'muted' }, ' · ' + reason(r.reason) + (r.upstream_error ? ' · ' + reason(r.upstream_error) : ''))]),
      h('td', null, fmtDur(r.duration_ms / 1000)),
      h('td', { class: 'r num' }, fmtBytes(r.bytes_down)), h('td', { class: 'r num' }, fmtBytes(r.bytes_up)))))));
  async function load() {
    if (loading) return;
    loading = true;
    try {
      const r = await api(`/api/clients/${encodeURIComponent(name)}/relay-flows?limit=${LIMIT}&offset=${offset}&q=${encodeURIComponent(q)}`);
      const text = q.toLowerCase(), open = r.active.filter(f => !text || (f.target || '').toLowerCase().includes(text)).sort((a, b) => b.ts - a.ts);
      live.replaceChildren(open.length ? h('div', { class: 'stack', style: 'gap:6px;margin-bottom:14px' }, h('strong', null, `${fmtNum(open.length)} open now`), rowsTable(open, true)) : '');
      table.replaceChildren(r.flows.length ? rowsTable(r.flows, false) : h('div', { class: 'empty' }, q ? 'No match' : 'No relay connections in ' + r.retention_days + ' days'));
      pager.replaceChildren(h('span', { class: 'muted small' }, r.total ? `${offset + 1}–${Math.min(offset + LIMIT, r.total)} of ${fmtNum(r.total)}` : ''),
        h('button', { class: 'btn sm', disabled: offset === 0, onClick: () => { offset = Math.max(0, offset - LIMIT); load(); } }, 'Newer'),
        h('button', { class: 'btn sm', disabled: offset + LIMIT >= r.total, onClick: () => { offset += LIMIT; load(); } }, 'Older'));
      note.textContent = `Kept for ${r.retention_days} days.` + (r.ready ? '' : ' Relay unreachable: open connections not shown.');
    } catch (e) { table.replaceChildren(h('div', { class: 'empty' }, e.message)); }
    finally { loading = false; }
  }
  load(); every(15000, () => { if (offset === 0) load(); });
  return card('Relay connections', h('div', null, live, table, pager, note), search, h('button', { class: 'btn sm', title: 'Refresh', onClick: load }, icon('refresh')));
}
// The audit log: time, event, (client,) by whom, detail.
function eventsTable(events, withClient) {
  if (!events.length) return h('div', { class: 'empty' }, 'No events');
  return h('div', { class: 'table-wrap' }, h('table', { class: 'tbl' }, h('thead', null, h('tr', null, h('th', null, 'Time'), h('th', null, 'Event'), withClient ? h('th', null, 'Client') : null, h('th', null, 'By'), h('th', null, 'Detail'))),
    h('tbody', null, events.map(e => h('tr', null, h('td', { class: 'num nowrap' }, fmtDateTime(e.ts)), h('td', null, e.kind.replace(/_/g, ' ')),
      withClient ? h('td', null, e.client_name ? h('a', { href: '#/clients/' + encodeURIComponent(e.client_name) }, e.client_name) : '') : null,
      h('td', null, e.actor || ''), h('td', { class: 'small muted' }, e.detail || ''))))));
}
// History of an earlier certificate with the same name is stored as "name#time".
function clientLabel(key) { return key.includes('#') ? key.split('#')[0] + ' (earlier)' : key; }
function rejectionsTable(list, withName) {
  return h('div', { class: 'table-wrap' }, h('table', { class: 'tbl' },
    h('thead', null, h('tr', null, withName ? h('th', null, 'Client') : null, h('th', null, 'Reason'), h('th', null, 'From'), h('th', { class: 'r' }, 'Attempts'), h('th', null, 'Last'))),
    h('tbody', null, list.map(r => h('tr', null,
      withName ? h('td', null, r.client || h('span', { class: 'muted' }, 'unknown')) : null,
      h('td', null, r.reason), h('td', { class: 'mono small' }, r.address), h('td', { class: 'r num' }, fmtNum(r.count)), h('td', { class: 'num' }, fmtAgo(r.last_ts)))))));
}
// A one-time link just made: its QR code, what to do with it, the link and the copy buttons.
function shareResult(r) {
  const copy = (text, what) => navigator.clipboard.writeText(text).then(() => toast(what + ' copied', 'ok'), () => toast('Copying needs HTTPS. Select the link instead.', 'err'));
  return [h('div', { class: 'qr' }, h('div', { class: 'code' }, h('img', { src: 'data:image/svg+xml;base64,' + btoa(r.qr_svg), alt: 'QR code of the link' })),
    h('div', { class: 'stack', style: 'flex:1;min-width:220px;gap:8px' },
      h('p', { style: 'margin:0' }, `${{ relay: 'Scan with the iPhone or iPad camera. Safari offers the profile.', xray: 'Scan with the phone camera. The page adds the Xray link to the app.', openvpn: 'Scan with the phone camera. OpenVPN Connect imports the profile.' }[r.kind]} Or send the link. Link previews do not use it up. One download, expires ${fmtDateTime(r.expires_at)}.`),
      h('div', { class: 'uri mono muted' }, r.url),
      h('div', { class: 'row' }, h('button', { class: 'btn sm', onClick: () => copy(r.url, 'Link') }, 'Copy link'), r.import_url ? h('button', { class: 'btn sm', onClick: () => copy(r.import_url, 'Import link') }, 'Copy import link') : null))),
    r.public ? '' : warnings(['No website hostname in Settings → Public addresses or OVPN_PROFILE_BASE_URL. The link uses this admin address and works only where it is reachable.'])];
}
function shareDialog(name, relayAvailable, xrayAvailable, preset) {
  const hours = h('select', { class: 'input' }, [['1', '1 hour'], ['24', '24 hours'], ['168', '7 days']].map(([v, l]) => h('option', { value: v, selected: v === '24' }, l)));
  const kind = h('select', { class: 'input' }, [['openvpn', 'OpenVPN', true], ['relay', 'Apple relay', relayAvailable], ['xray', 'Xray', xrayAvailable]].filter(o => o[2]).map(([v, l]) => h('option', { value: v }, l)));
  if (preset) kind.value = preset;
  const out = h('div', { class: 'stack', style: 'gap:10px' });
  const make = async () => {
    let r;
    try { r = await api(`/api/clients/${encodeURIComponent(name)}/share`, { method: 'POST', body: { hours: Number(hours.value), kind: kind.value } }); } catch (e) { toast(e.message, 'err'); return; }
    out.replaceChildren(...shareResult(r));
  };
  dialog({ title: `Share profile · ${name}`, wide: true, body: h('div', { class: 'stack' },
    h('div', { class: 'row', style: 'align-items:flex-end' }, relayAvailable || xrayAvailable ? field('Profile', kind) : null, field('Valid for', hours), h('button', { class: 'btn primary', onClick: make }, 'Create link')), out),
    buttons: [{ label: 'Done', cls: 'primary', value: true }] });
}
// One-time links to the chosen profiles, sent to the client's email address (Settings → Email),
// with an invitation to the bot while no Telegram account is linked.
function emailDialog(name, relayAvailable, xrayAvailable, only) {
  const to = h('input', { class: 'input', type: 'email', placeholder: 'name@example.com', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Email address' });
  const hours = h('select', { class: 'input' }, [['24', '24 hours'], ['72', '3 days'], ['168', '7 days']].map(([v, l]) => h('option', { value: v, selected: v === '72' }, l)));
  const kinds = [['openvpn', 'OpenVPN', true], ['relay', 'Apple relay', relayAvailable], ['xray', 'Xray', xrayAvailable]].filter(o => o[2])
    .map(([v, l]) => [v, h('input', { type: 'checkbox', checked: !only || only === v, 'aria-label': l }), l]);
  dialog({ title: `Send by email · ${name}`, body: h('div', { class: 'form' },
    h('p', { class: 'small muted', style: 'margin:0' }, 'One one-time link per chosen profile, plus a bot invitation if Telegram is not linked.'),
    field('Email address', to),
    h('div', { class: 'row', style: 'gap:14px' }, kinds.map(([, box, label]) => h('label', { class: 'row', style: 'gap:6px;align-items:center' }, box, label))),
    field('Links valid for', hours)),
    buttons: [{ label: 'Cancel', value: null }, { label: 'Send', cls: 'primary', onClick: async () => {
      const picked = kinds.filter(([, box]) => box.checked).map(([v]) => v);
      if (!picked.length) { toast('Choose at least one profile', 'err'); return false; }
      try {
        const r = await api(`/api/clients/${encodeURIComponent(name)}/email`, { method: 'POST', body: { to: to.value.trim(), kinds: picked, hours: Number(hours.value) } });
        toast(`Sent to ${r.to}` + (r.skipped.length ? ` · not sent: ${r.skipped.map(x => x.kind + ' (' + x.reason + ')').join(', ')}` : ''), r.skipped.length ? 'err' : 'ok');
        return true;
      } catch (e) { toast(e.message, 'err'); return false; }
    } }] });
}
function staticIpDialog(c, after) {
  const ip = h('input', { class: 'input', value: c.static_ip || '', placeholder: 'empty = dynamic' });
  dialog({ title: 'Static IP · ' + c.name, body: h('div', { class: 'form' }, field('IPv4 address', ip, `In the VPN subnet, outside the pool and the guest range ${state.user.guest_sub}. The client's first device gets it on its next connection.`)),
    buttons: [{ label: 'Cancel', value: null }, { label: 'Save', cls: 'primary', onClick: async () => { try { await api(`/api/clients/${encodeURIComponent(c.name)}/static-ip`, { method: 'PUT', body: { ip: ip.value.trim() || null } }); toast('Static IP saved', 'ok'); after(); return true; } catch (e) { toast(e.message, 'err'); return false; } } }] });
}
function sessionsTable(list, withName) {
  if (!list.length) return h('div', { class: 'empty' }, 'No sessions recorded');
  const nameCell = s => h('td', { class: 'name-cell' }, s.client_name.includes('#') ? h('span', { class: 'muted', title: 'An earlier certificate with this name' }, clientLabel(s.client_name)) : h('a', { href: '#/clients/' + encodeURIComponent(s.client_name) }, s.client_name));
  const open = s => s.via === 'relay' ? s.state !== 'ended' : !s.disconnected_at;
  return h('div', { class: 'table-wrap' }, h('table', { class: 'tbl' },
    h('thead', null, h('tr', null, withName ? h('th', null, 'Client') : null, h('th', null, 'Via'), h('th', null, 'Connected'), h('th', null, 'Duration'), h('th', null, 'From'), h('th', null, 'VPN IP'), h('th', null, 'Device'), h('th', { class: 'r' }, 'Download'), h('th', { class: 'r' }, 'Upload'))),
    h('tbody', null, list.map(s => s.via === 'relay' ? h('tr', null,
      withName ? nameCell(s) : null, h('td', null, viaTag(s)),
      h('td', { class: 'num' }, fmtDateTime(s.connected_at)),
      h('td', null, s.state === 'active' ? h('span', { class: 'good-text' }, h('span', { class: 'dot-live' }), fmtDur(Date.now() / 1000 - s.connected_at)) : fmtDur(s.last_seen - s.connected_at),
        s.state === 'idle' ? h('span', { class: 'muted small', title: 'No open connection; a new session starts after five minutes without one' }, ' · idle') : null),
      // Relay sessions carry no client address and no device.
      h('td', { class: 'small muted', colSpan: 3 }, `${fmtNum(s.connections)} connection${s.connections === 1 ? '' : 's'}${s.open ? ` · ${fmtNum(s.open)} open` : ''}${s.denied || s.failed ? ` · ${fmtNum(s.denied)} blocked, ${fmtNum(s.failed)} failed` : ''}`),
      h('td', { class: 'r num' }, fmtBytes(s.bytes_out)), h('td', { class: 'r num' }, fmtBytes(s.bytes_in)))
      : h('tr', null,
      withName ? nameCell(s) : null, h('td', null, viaTag(s)),
      h('td', { class: 'num' }, fmtDateTime(s.connected_at)),
      h('td', null, !open(s) ? fmtDur(s.disconnected_at - s.connected_at) : h('span', { class: 'good-text' }, h('span', { class: 'dot-live' }), fmtDur(Date.now() / 1000 - s.connected_at)),
        // a visit: several connections of one client from one address, merged
        s.connections > 1 ? h('span', { class: 'muted small', title: 'Reconnects from the same address, at most 15 minutes apart' }, ` · ${fmtNum(s.connections)} connections, ${fmtDur(s.online_seconds)} online`) : null,
        s.disconnected_at && s.end_reason ? h('span', { class: 'muted small' }, ' · ' + s.end_reason) : null),
      fromCell({ ...s, proto: null }), h('td', { class: 'mono small' }, s.vpn_ip || '—'), deviceCell(s),
      h('td', { class: 'r num' }, fmtBytes(s.bytes_out)), h('td', { class: 'r num' }, fmtBytes(s.bytes_in)))))));
}

/* ------------------------------------------------------------- sessions */
function sessionsView(el) {
  let offset = 0, total = 0, name = state.route.param || '', active = false, merge = !name, via = 'all';
  const LIMIT = 100;
  const table = h('div');
  const pager = h('div', { class: 'row', style: 'justify-content:flex-end;padding:10px 16px' });
  const nameIn = h('input', { class: 'input search', value: name, placeholder: 'Filter by client name', onChange: e => { name = e.target.value.trim(); offset = 0; load(); } });
  const activeIn = h('label', { class: 'check' }, h('input', { type: 'checkbox', onChange: e => { active = e.target.checked; offset = 0; load(); } }), 'Active only');
  const mergeIn = h('label', { class: 'check', title: 'Show the OpenVPN reconnects of one client from one address, at most 15 minutes apart, as one visit' }, h('input', { type: 'checkbox', checked: merge, onChange: e => { merge = e.target.checked; offset = 0; load(); } }), 'Merge reconnects');
  const viaSeg = h('div', { class: 'seg', role: 'group', 'aria-label': 'Connection type' }, [['all', 'All'], ['vpn', 'OpenVPN'], ['relay', 'Apple relay']].map(([v, label]) =>
    h('button', { class: v === via ? 'active' : '', onClick: e => { via = v; offset = 0; viaSeg.querySelectorAll('button').forEach(b => b.classList.toggle('active', b === e.currentTarget)); load(); } }, label)));
  const count = h('span');
  const quality = h('div');
  const qualityTitle = h('h2', null, 'OpenVPN connection quality');
  el.append(topbar('Sessions', count, nameIn, viaSeg, activeIn, mergeIn, h('button', { class: 'btn', onClick: () => { load(); loadQuality(); } }, icon('refresh'), 'Refresh')),
    h('div', { class: 'stack' }, h('section', { class: 'card' }, table, pager), h('section', { class: 'card' }, h('div', { class: 'card-h' }, qualityTitle, rangeControl(loadQuality)), h('div', { class: 'card-b' }, quality))));
  async function loadQuality() {
    qualityTitle.textContent = 'OpenVPN connection quality';
    let rows;
    try { const r = await api(`/api/connections?${rangeQuery()}`); rows = r.clients; showPeriod(r); } catch (e) { toast(e.message, 'err'); return; }
    if (!rows.length) { quality.replaceChildren(h('div', { class: 'empty' }, 'No OpenVPN sessions in this period')); return; }
    const n = (v, of) => h('td', { class: 'r num' }, v ? fmtNum(v) : h('span', { class: 'muted' }, '0'), v && of ? h('span', { class: 'muted small' }, ` ${Math.round(v / of * 100)}%`) : null);
    quality.replaceChildren(h('div', { class: 'table-wrap' }, h('table', { class: 'tbl' },
      h('thead', null, h('tr', null, h('th', null, 'Client'), h('th', null, 'Device'), h('th', { class: 'r' }, 'Sessions'), h('th', { class: 'r', title: 'Half of the sessions were shorter than this' }, 'Median'), h('th', { class: 'r' }, 'Under 1 min'),
        h('th', { class: 'r', title: 'The client said goodbye. A phone does this every time it goes to sleep.' }, 'Left'), h('th', { class: 'r', title: 'The client vanished: no keepalive arrived (lost signal, crashed, blocked)' }, 'Timed out'),
        h('th', { class: 'r', title: 'A TCP connection was closed' }, 'Closed'), h('th', { class: 'r', title: 'Server restart, disconnected by an admin, or no reason in the log' }, 'Other'), h('th', { class: 'r', title: 'Sessions over the TCP fallback: UDP did not get through' }, 'Over TCP'))),
      h('tbody', null, rows.map(r => h('tr', null,
        h('td', { class: 'name-cell' }, r.name.includes('#') ? h('span', { class: 'muted' }, clientLabel(r.name)) : h('a', { href: '#/clients/' + encodeURIComponent(r.name) }, r.name)),
        deviceCell(r), h('td', { class: 'r num' }, fmtNum(r.sessions)), h('td', { class: 'r num' }, r.median_seconds === null ? '—' : fmtDur(r.median_seconds)),
        n(r.short, r.sessions), n(r.left), n(r.timed_out), n(r.closed), n(r.other), n(r.tcp, r.sessions)))))),
      h('p', { class: 'small muted', style: 'margin:10px 0 0' }, 'Sessions that started in the period. Phones leave when they sleep, so many short "left" sessions are normal. Timeouts and TCP sessions point to network problems.'));
  }
  async function load() {
    table.classList.add('loading');
    try {
      const r = await api(`/api/sessions?limit=${LIMIT}&offset=${offset}&active=${active}&merge=${merge}&via=${via}${name ? '&name=' + encodeURIComponent(name) : ''}`);
      const what = via === 'relay' ? 'relay session' : merge && via === 'vpn' ? 'visit' : 'session';
      total = r.total; count.textContent = `${fmtNum(total)} ${what}${total === 1 ? '' : 's'}`;
      table.replaceChildren(sessionsTable(r.sessions, true));
      pager.replaceChildren(h('span', { class: 'muted small' }, total ? `${offset + 1}–${Math.min(offset + LIMIT, total)} of ${fmtNum(total)}` : ''),
        h('button', { class: 'btn sm', disabled: offset === 0, onClick: () => { offset = Math.max(0, offset - LIMIT); load(); } }, 'Previous'),
        h('button', { class: 'btn sm', disabled: offset + LIMIT >= total, onClick: () => { offset += LIMIT; load(); } }, 'Next'));
    } catch (e) { toast(e.message, 'err'); }
    table.classList.remove('loading');
  }
  load(); loadQuality();
  return null;
}

/* --------------------------------------------------------------- server */
// "1197/udp, 1196/tcp" for a list of {port, proto}.
// The stored log lines of one or more sources (GET /api/logs), newest at the bottom, with a time
// range, a search and a download; actions: more controls in the card header. A source with `url` instead of `source` is a file read now
// (the OpenVPN status file): no filters.
function logsCard(sources, note, ...actions) {
  const pre = h('pre', { class: 'log mono' });
  const tabs = h('div', { class: 'tabs' });
  const foot = h('p', { class: 'small muted', style: 'margin:0' });
  let source = sources[0], asked = 0, qTimer = null;
  const auto = h('input', { type: 'checkbox', checked: true });
  const search = h('input', { class: 'input', type: 'search', placeholder: 'Search', 'aria-label': 'Search the log', style: 'width:auto;flex:1 1 160px',
    onInput: () => { clearTimeout(qTimer); qTimer = setTimeout(load, 300); } });
  const date = label => h('input', { class: 'input', type: 'datetime-local', 'aria-label': label, style: 'width:auto', onChange: () => { draw(); load(); } });
  const from = date('From'), to = date('To');
  const newest = h('button', { class: 'btn sm', type: 'button', onClick: () => { from.value = to.value = ''; draw(); load(); } }, 'Newest');
  const download = h('a', { class: 'btn sm', download: '', title: 'The lines these filters show, 20000 at most, as a text file' }, icon('download'), 'Download');
  const tools = h('div', { class: 'row', style: 'gap:8px;flex-wrap:wrap;align-items:center' }, search,
    h('span', { class: 'small muted' }, 'From'), from, h('span', { class: 'small muted' }, 'to'), to, newest, download);
  const secs = input => input.value ? String(Math.floor(new Date(input.value).getTime() / 1000)) : null;
  const query = () => {
    const qs = new URLSearchParams({ source: source.source });
    if (search.value.trim()) qs.set('q', search.value.trim());
    if (secs(from)) qs.set('since', secs(from));
    if (secs(to)) qs.set('until', secs(to));
    return qs;
  };
  const stamp = ts => {
    const d = new Date(ts * 1000), p = n => String(n).padStart(2, '0');
    return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  };
  function draw() {
    const stored = !source.url;
    tools.hidden = !stored;
    newest.hidden = !from.value && !to.value;
    download.href = stored ? '/api/logs.txt?' + query() : '#';
    foot.textContent = !stored ? 'The file as it is now.'
      : from.value || to.value ? `Stored lines ${from.value ? 'from ' + from.value.replace('T', ' ') : ''}${to.value ? ' to ' + to.value.replace('T', ' ') : ' on'}, 5000 at most. Kept for 14 days.`
      : 'The newest 1000 stored lines. Kept for 14 days. Times are your browser’s.';
    if (note) foot.textContent += ' ' + note;
  }
  async function load() {
    const mine = ++asked;          // an older, slower answer must not replace a newer one
    draw();
    try {
      let text;
      if (source.url) text = await api(source.url);
      else {
        const qs = query();
        qs.set('limit', from.value || to.value ? '5000' : '1000');
        const rows = await api('/api/logs?' + qs);
        text = rows.map(r => `${stamp(r.ts)}  ${r.line}`).join('\n');
      }
      if (mine !== asked) return;
      pre.textContent = text || (search.value || from.value || to.value ? 'No line matches.' : '(empty)');
      pre.scrollTop = pre.scrollHeight;
    } catch (e) { if (mine === asked) pre.textContent = e.message; }
  }
  for (const s of sources) tabs.append(h('button', { class: s === source ? 'active' : '', onClick: e => { source = s; tabs.querySelectorAll('button').forEach(b => b.classList.toggle('active', b === e.currentTarget)); load(); } }, s.label));
  load(); every(10000, () => { if (auto.checked && !to.value) load(); });
  return card('Logs', h('div', { class: 'stack', style: 'gap:10px' }, sources.length > 1 ? tabs : null, tools, pre, foot), ...actions,
    h('label', { class: 'check small', title: 'Read new lines every 10 seconds (not while a "to" time is set)' }, auto, 'auto-refresh'), h('button', { class: 'btn sm', onClick: load, 'aria-label': 'Refresh the log' }, icon('refresh')));
}
function socks(list, sorted) { const s = list.map(x => `${x.port}/${x.proto}`); return (sorted ? s.sort() : s).join(', '); }
// The OpenVPN page: state, PKI, 2FA, the profile address and VPN network settings, config files, logs.
function openvpnView(el) {
  const body = h('div', { class: 'stack' });
  const sub = h('span');
  el.append(topbar('OpenVPN', sub, h('button', { class: 'btn danger', onClick: async () => { if (await confirmDialog('Restart OpenVPN', 'All clients disconnect and reconnect by themselves. Config changes apply on restart.', 'Restart', true)) await withToast(api('/api/server/restart', { method: 'POST' }), 'OpenVPN is restarting'); } }, icon('power'), 'Restart OpenVPN')), body);
  let info = null;
  const status = h('div', { class: 'grid two' });
  const tfaCard = h('div'), ccCard = h('div');
  body.append(status, h('div', { class: 'grid two' }, tfaCard, ccCard),
    networkSettingsCard([['remote', 'Profile address'], ['vpn', 'VPN network']], 'Settings'), configEditor(),
    logsCard([{ label: 'openvpn.log', source: 'openvpn' }, { label: '2FA log', source: 'oath' },
              { label: 'status file', url: '/api/server/log?which=status&lines=300' }],
             'OpenVPN lines of this service’s own polling (status, load-stats, version) are not stored.'),
    eventsCard());
  const kv = pairs => h('dl', { class: 'kv' }, pairs.filter(Boolean).map(([k, v]) => [h('dt', null, k), h('dd', null, v)]));
  const expiry = (c, warnDays) => { if (!c || !c.not_after) return '—'; const d = Math.floor((c.not_after - Date.now() / 1000) / 86400); return h('span', { class: d < warnDays ? 'badge expiring' : '' }, `${fmtDate(c.not_after)} (${fmtDays(d)})`); };

  async function load() {
    try { info = await api('/api/server'); } catch (e) { toast(e.message, 'err'); return; }
    const live = info.live, p = info.pki, crl = p.crl;
    sub.textContent = live.connected ? `${shortVer(live.version)} · management connected ${fmtAgo(live.connected_since)}` : 'management interface unreachable';
    const tfaToggle = h('input', { type: 'checkbox', checked: info.tfa_enforced, onChange: async e => {
      const on = e.target.checked;
      if (!await confirmDialog(on ? 'Enforce two-factor authentication' : 'Stop enforcing 2FA', on ? 'Every client must send its name and a TOTP code. Clients without a secret are rejected. Applies after an OpenVPN restart.' : 'Clients connect with certificates only. Applies after an OpenVPN restart.', on ? 'Enforce' : 'Disable', !on)) { e.target.checked = !on; return; }
      await withToast(api('/api/server/tfa', { method: 'PUT', body: { enforced: on } }), 'Saved. Restart OpenVPN to apply.'); load();
    } });
    status.replaceChildren(
        card('Status', kv([
          ['OpenVPN', live.version || '—'],
          ['Management', h('span', null, h('span', { class: 'status-dot' + (live.connected ? ' on' : ''), style: 'display:inline-block;margin-right:6px' }), live.connected ? `${info.management.host}:${info.management.port}${info.management.password ? ', password' : ''}` : (live.error || 'disconnected'))],
          ['Data channel offload', live.stats && live.stats.dco_enabled !== undefined ? (live.stats.dco_enabled === '1' ? good('on (kernel)') : 'not available') : '—'],
          ['Connected clients', live.connected ? String(live.clients.length) : '—'],
          ['Since process start', live.load && live.load.bytesin !== undefined ? `↓ ${fmtBytes(live.load.bytesout)} · ↑ ${fmtBytes(live.load.bytesin)}` : '—'],
          ['Listening on', h('span', null, socks(info.listen), h('span', { class: 'muted small' }, ' · server.conf'))],
          ['Client profiles point to', h('span', { class: socks(info.remote.remotes, true) !== socks(info.listen, true) ? 'badge expiring' : '' },
            `${info.remote.host || '(not set)'} · ${socks(info.remote.remotes)}`)],
          ['UI version', info.ui_version],
          ['Backups', !info.backup.enabled ? 'off (OVPN_BACKUP_KEEP=0)' : info.backup.last ? h('span', null, `${fmtAgo(info.backup.last)} · ${fmtBytes(info.backup.size)} · ${info.backup.count} kept in `, h('span', { class: 'mono small' }, info.backup.dir), info.backup.encrypted ? ' · encrypted' : h('span', { class: 'warn-text', title: 'The archives hold the CA key. Set OVPN_BACKUP_RECIPIENT to an age public key to encrypt them.' }, ' · not encrypted')) : 'none yet (first one a minute after start)'],
        ]), h('button', { class: 'btn sm', onClick: () => withToast(api('/api/server/backup', { method: 'POST' }), 'Backup written').then(load) }, 'Back up now')),
        card('PKI', kv([
          ['Certificate authority', h('span', null, p.ca ? p.ca.cn : '—', ' · expires ', expiry(p.ca, 90))],
          ['Server certificate', h('span', null, p.server ? p.server.cn : '—', ' · expires ', expiry(p.server, 30))],
          ['Key algorithm', p.algo === 'ec' ? `EC ${p.curve || ''}` : `RSA ${p.key_size || ''}`],
          ['Default client validity', `${p.cert_days} days`],
          ['tls-crypt key', p.tls_key ? good('present') : h('span', { class: 'badge revoked' }, 'missing')],
          ['Revocation list', crl.exists ? h('span', null, `${crl.revoked} revoked · next update `, expiry({ not_after: crl.next_update }, 30)) : h('span', { class: 'badge revoked' }, 'missing')],
        ]), h('button', { class: 'btn sm', onClick: () => withToast(api('/api/server/crl', { method: 'POST' }), 'CRL regenerated').then(load) }, 'Regenerate CRL')));
    tfaCard.replaceChildren(card('Two-factor authentication', h('div', { class: 'stack', style: 'gap:8px' },
        h('label', { class: 'check' }, tfaToggle, h('b', null, 'Require a TOTP code from every client')),
        h('p', { class: 'small muted', style: 'margin:0' }, 'Turn on 2FA for each client first, then enforce and restart. Clients without a secret cannot connect.'))));
    const v2 = info.control_channel === 'tls-crypt-v2';
    ccCard.replaceChildren(card('Control channel key', h('div', { class: 'stack', style: 'gap:8px' },
      h('div', null, h('b', null, v2 ? 'One key per client (tls-crypt-v2)' : info.control_channel === 'tls-crypt' ? 'One key shared by all clients (tls-crypt)' : info.control_channel)),
      h('p', { class: 'small muted', style: 'margin:0' }, 'A key per client keeps a leaked profile from exposing a shared key, and drops unknown clients before TLS. Switching changes every profile: after the restart, clients need their new profile.'),
      h('div', null, h('button', { class: 'btn' + (v2 ? '' : ' primary'), onClick: async () => {
        if (await confirmDialog(v2 ? 'Switch to one shared key' : 'Switch to a key per client', 'Every profile changes. After the restart, clients connect only with the new profile.', 'Switch', true)) {
          await withToast(api('/api/server/control-channel', { method: 'PUT', body: { per_client: !v2 } }), 'Saved. Restart OpenVPN, then send the profiles again.'); load();
        } } }, v2 ? 'Switch to one shared key' : 'Switch to a key per client')))));
  }
  function configEditor() {
    const tabs = h('div', { class: 'tabs' });
    const ta = h('textarea', { class: 'input code', spellcheck: 'false' });
    const hint = h('div', { class: 'small muted' });
    let which = 'server';
    const files = { server: 'server.conf', client: 'client.conf (profile template)', vars: 'easy-rsa vars' };
    async function open(w) {
      which = w; tabs.querySelectorAll('button').forEach(b => b.classList.toggle('active', b.dataset.w === w));
      try { const r = await api('/api/server/config/' + w); ta.value = r.content; hint.textContent = r.path + (w === 'server' ? ' · restart OpenVPN after saving' : w === 'client' ? ' · profiles are rebuilt on save' : ' · for new certificates'); } catch (e) { toast(e.message, 'err'); }
    }
    for (const [w, label] of Object.entries(files)) tabs.append(h('button', { dataset: { w }, onClick: () => open(w) }, label));
    open('server');
    return card('Configuration', h('div', { class: 'stack', style: 'gap:10px' }, tabs, ta, h('div', { class: 'row' }, h('button', { class: 'btn primary', onClick: async () => { const r = await withToast(api('/api/server/config/' + which, { method: 'PUT', body: { content: ta.value } }), 'Saved'); if (r.restart_required) toast('Restart OpenVPN to apply server.conf'); } }, 'Save'), h('button', { class: 'btn', onClick: () => open(which) }, 'Reload'), hint)));
  }
  function eventsCard() {
    const wrap = h('div');
    async function load() {
      try {
        const r = await api('/api/events?limit=100');
        wrap.replaceChildren(eventsTable(r.events, true));
      } catch (e) { toast(e.message, 'err'); }
    }
    load(); every(30000, load);
    return card('Audit log', wrap);
  }
  load();
  return { onLive: live => { if (info && info.live.connected !== live.connected) load(); } };
}
