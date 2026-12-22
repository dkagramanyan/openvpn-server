'use strict';
/* Apple relay page: state, settings, profile signing, activity and logs; the profile download button. */

// The relay service itself. Each client's sessions, traffic and connection log are on the
// Clients and Sessions pages, next to its OpenVPN ones.
function relayView(el) {
  const summary = h('div', { class: 'grid kpi' });
  const active = h('div'), events = h('div');
  const activeExpanded = new Set(), historyExpanded = new Set();
  const filter = h('input', { class: 'input', type: 'search', placeholder: 'Filter by client or destination', 'aria-label': 'Filter relay activity', style: 'width:auto;flex:1 1 200px', onInput: () => draw() });
  let info = null, loading = false, view = 'open';
  const signingSetup = relaySigningCard();
  const sub = h('span', null, 'loading…');
  // The complete relay log: switched at once, no restart (PUT /api/relay/debug).
  let debugBusy = false;
  const debug = h('input', { type: 'checkbox', onChange: async () => {
    const on = debug.checked;
    debugBusy = true;
    try {
      const r = await withToast(api('/api/relay/debug', { method: 'PUT', body: { debug: on } }), on ? 'Complete log on' : 'Complete log off');
      if (!r.applied) toast('The relay did not answer. It takes this setting when it is back.');
    } catch (_) { debug.checked = !on; }
    finally { debugBusy = false; }
  } });
  // Open connections or the recent events, one at a time.
  const views = h('div', { class: 'tabs', style: 'margin:0;flex:1 1 auto' }, [['open', 'Open now'], ['recent', 'Recent']].map(([id, label]) =>
    h('button', { class: id === view ? 'active' : '', type: 'button', onClick: e => {
      view = id; views.querySelectorAll('button').forEach(b => b.classList.toggle('active', b === e.currentTarget));
      active.hidden = view !== 'open'; events.hidden = view !== 'recent'; hint.hidden = view !== 'recent';
    } }, label)));
  const hint = h('p', { class: 'small muted', style: 'margin:0', hidden: true },
    'The last 500 relay events since the relay started, refused requests too. A client page shows the history of that client.');
  events.hidden = true;
  // State first, then the settings, the signing, the activity and the log.
  el.append(topbar('Apple relay', sub,
    h('button', { class: 'btn', onClick: () => { load(); loadSigning(); } }, icon('refresh'), 'Refresh')),
    h('div', { class: 'stack' }, summary,
      networkSettingsCard([['relayAddress', 'Profile address'], ['relayNetwork', 'Relay network'], ['relay', 'Profiles']], 'Settings'),
      signingSetup.card,
      card('Activity', h('div', { class: 'stack', style: 'gap:12px' },
        h('div', { class: 'row', style: 'gap:12px;flex-wrap:wrap;align-items:flex-end' }, views, filter), active, events, hint)),
      logsCard([{ label: 'relay', source: 'relay' }], 'With "complete log" on, the relay also writes every DNS query of the phones and a line every 10 seconds per HTTP/3 connection, and it has no limit of lines per second. Turn it off when you are done.',
        h('label', { class: 'check small', title: 'Every line, while you look for a problem' }, debug, 'complete log'))));
  const reason = value => (value || '').replace(/_/g, ' ');
  function table(rows, current) {
    const text = filter.value.toLowerCase();
    rows = rows.filter(r => `${r.client} ${r.target} ${r.reason}`.toLowerCase().includes(text));
    if (!rows.length) return h('div', { class: 'empty' }, current ? 'No active relay connections' : 'No matching relay activity');
    return h('div', { class: 'table-wrap' }, h('table', { class: 'tbl' },
      h('thead', null, h('tr', null, ['Time', 'Protocol', 'Destination', 'Result', 'Duration', 'Download', 'Upload'].map(t => h('th', null, t)))),
      h('tbody', null, rows.map(r => h('tr', null,
        h('td', { class: 'nowrap' }, fmtDateTime(r.ts)),
        h('td', null, r.protocol || '—', r.transport ? h('span', { class: 'muted small' }, ' · ' + ({ http2: 'h2', http3: 'h3' }[r.transport] || r.transport)) : null),
        h('td', { class: 'mono small' }, r.target || '—'), h('td', null, r.status ? `${r.status} · ${r.kind}` : r.kind, h('div', { class: 'small muted' }, reason(r.reason), r.deny_reason ? ` · ${reason(r.deny_reason)}${r.deny_client ? ' (' + r.deny_client + ')' : ''}` : ''), r.upstream_error ? h('div', { class: 'small muted' }, reason(r.upstream_error)) : null),
        h('td', null, fmtDur(r.duration_ms / 1000)), h('td', { class: 'r num' }, r.bytes_counted ? fmtBytes(r.bytes_down) : '—'),
        h('td', { class: 'r num' }, r.bytes_counted ? fmtBytes(r.bytes_up) : '—'))))));
  }
  function groups(current) {
    const rows = current ? info.active : [...info.events].reverse();
    const expanded = current ? activeExpanded : historyExpanded;
    const needle = filter.value.toLowerCase();
    const clients = (info.clients || []).filter(c => (!current || c.active > 0) &&
      ((c.client || '').toLowerCase().includes(needle) || rows.some(r => r.client === c.client && `${r.target} ${r.reason} ${r.upstream_error || ''}`.toLowerCase().includes(needle))));
    if (!clients.length) return h('div', { class: 'empty' }, current ? 'No active relay connections' : 'No matching relay activity');
    return h('div', { class: 'stack', style: 'gap:12px' }, clients.map(c => {
      const details = h('details', { class: 'relay-user', onToggle: e => {
        if (!e.currentTarget.isConnected) return;
        if (e.currentTarget.open) expanded.add(c.client); else expanded.delete(c.client);
      } }, h('summary', { class: 'row', style: 'cursor:pointer;padding:8px 0;flex-wrap:wrap' },
        h('span', { class: 'relay-toggle', 'aria-hidden': 'true' }, '›'), c.client ? h('a', { href: '#/clients/' + encodeURIComponent(c.client) }, h('strong', null, c.client)) : h('strong', null, 'Unauthenticated requests'),
        c.client ? h('span', { class: 'pill' }, c.guest ? 'Guest' : 'Full') : null,
        h('span', { class: 'small' }, current ? `${fmtNum(c.active)} connections · ${c.tcp} TCP / ${c.udp} UDP · ${c.destinations} destinations` : `${fmtNum(c.accepted)} accepted · ${fmtNum(c.failed)} failed · ${fmtNum(c.denied)} denied`),
        h('span', { class: 'small muted' }, `↓ ${fmtBytes(c.bytes_down)} · ↑ ${fmtBytes(c.bytes_up)}`)),
        h('div', { class: 'stack', style: 'gap:8px' }, c.uncounted_flows ? h('span', { class: 'small muted' }, `${c.uncounted_flows} flows have uncounted payload bytes`) : null, c.last_error ? h('div', { class: 'small muted' }, `Last issue: ${reason(c.last_error)} · ${fmtDateTime(c.last_error_at)}`) : null,
          table(rows.filter(r => r.client === c.client), current)));
      details.open = expanded.has(c.client);
      return details;
    }));
  }
  function draw() {
    if (!info) return;
    // Older relays report one "transport" and no "transports".
    const open = info.transports || {};
    const limits = info.limits;
    const running = info.ready && info.policy_ready !== false;
    const m = info.metrics || {};
    setChildren(sub, running ? good('Running') : h('span', { class: 'bad-text' }, !info.ready ? 'Unavailable' : 'Policy unavailable'));
    summary.replaceChildren(
      tile('Relay', running ? good('Running') : h('span', { class: 'bad-text' }, !info.ready ? 'Unavailable' : 'Policy unavailable'), info.ready ? `started ${fmtDateTime(info.started_at)}` : info.message),
      tile('Listening', !info.ready ? '—' : [open.http3 ? 'HTTP/3' : null, open.http2 ? 'HTTP/2' : null].filter(Boolean).join(' + ') || 'nothing', !info.ready ? '' : relayPorts(info).join(' · ')),
      tile('Certificate', !info.ready ? '—' : !info.tls ? 'none' : `${Math.max(0, Math.floor((info.tls.not_after - Date.now() / 1000) / 86400))} days left`,
        !info.tls ? 'data/relay-tls/ is empty' : `${(info.tls.names || []).join(', ')} · ${info.tls.issuer || ''} · until ${fmtDate(info.tls.not_after)}`),
      tile('Open connections', info.ready ? fmtNum(info.active.length) : '—', limits ? `limit ${fmtNum(limits.flows)} · ${fmtNum(limits.per_client)} per client` : ''),
      tile('Since the relay started', info.ready ? fmtNum(info.total || 0) : '—', `accepted · ${fmtNum(info.failed || 0)} failed · ${fmtNum(info.denied || 0)} denied`
        + ((info.metrics || {}).udp_oversize_drops_total ? ` · ${fmtNum(info.metrics.udp_oversize_drops_total)} oversize UDP dropped` : '')),
      // DNS over HTTPS of profiles with phone DNS: none answered while phones are connected = their lookups never arrive.
      tile('Phone DNS', info.ready ? fmtNum(m.doh_queries_total || 0) : '—', `answered since the relay started · ${fmtNum(m.doh_denied_total || 0)} refused · ${fmtNum(m.doh_failures_total || 0)} failed`));
    active.replaceChildren(groups(true));
    events.replaceChildren(groups(false));
  }
  async function load() {
    if (loading) return;
    loading = true;
    try { info = await api('/api/relay/status'); if (!debugBusy) debug.checked = !!info.debug; draw(); } catch (e) { events.textContent = e.message; }
    finally { loading = false; }
  }
  const loadSigning = signingSetup.load;
  load(); loadSigning(); every(5000, load); every(60000, loadSigning);
  return null;
}

function relaySigningCard() {
  const status = h('div', { class: 'stack', style: 'gap:6px' });
  const url = h('input', { class: 'input', type: 'url', placeholder: 'http://127.0.0.1:8085/internal/relay-sign' });
  const token = h('input', { class: 'input', type: 'password', autocomplete: 'new-password' });
  const required = h('input', { type: 'checkbox', checked: true });
  let initialized = false;
  function show(s) {
    if (!initialized) {
      url.value = s.url || '';
      required.checked = s.required; initialized = true;
    }
    token.placeholder = s.token_configured ? 'Saved. Leave empty to keep it.' : 'Signing token';
    status.replaceChildren(h('strong', null, s.ready ? good('Signed downloads are on') : h('span', { class: s.required || s.configured ? 'bad-text' : 'warn-text' },
      s.configured ? 'The signer does not answer. Downloads are blocked.' : s.required ? 'Downloads are blocked: signing is not set up.' : 'Unsigned downloads are allowed.')),
      h('span', { class: 'small muted' }, s.ready ? `${s.subject} · expires ${fmtDateTime(s.expires_at)}` : s.message));
  }
  async function load() { try { show(await api('/api/relay/signing')); } catch(e) { status.textContent = e.message; } }
  const result = card('Profile signing', h('div', { class: 'stack' }, status,
    h('div', { class: 'form cols' },
      field('Signer URL', url, 'The signer on this server: http://127.0.0.1:8085/internal/relay-sign'),
      field('Signing token', token, 'RELAY_PROFILE_SIGNING_TOKEN in .env. This page never shows it.')),
    h('div', { class: 'field' }, h('label', { class: 'check' }, required, 'Block unsigned downloads'),
      h('div', { class: 'help' }, 'Installed unsigned profiles keep working. To get a signed one, delete the old profile on the device and download it again.')),
    h('div', { class: 'row' }, h('button', { class: 'btn primary', onClick: async () => {
      try {
        const s = await withToast(api('/api/relay/signing', { method: 'PUT', body: { url: url.value.trim(), token: token.value.trim() || null, required: required.checked } }), 'Signing settings saved');
        token.value = ''; show(s);
      } catch (_) {}
    } }, 'Save signing'), h('button', { class: 'btn', onClick: load, title: 'Ask the signer again' }, 'Check signer'),
    h('button', { class: 'btn', title: 'Forget the values saved here and use the ones in .env', onClick: async () => {
      try {
        const s = await withToast(api('/api/relay/signing', { method: 'PUT', body: { use_environment: true } }), 'Using the values in .env');
        initialized = false; token.value = ''; show(s);
      } catch (_) {}
    } }, 'Use .env values'))));
  return { card: result, load };
}

// The relay's client listeners with their ports, from its status ("addresses": what each one binds).
function relayPorts(status) {
  const open = status.transports || {};
  const at = status.addresses || {};
  const port = bind => bind && bind !== 'off' ? bind.replace(/^.*:/, '') : null;
  const state = up => up ? 'open' : 'closed';
  return [
    `UDP ${port(at.http3) || '?'} ${state(open.http3)}`,
    `TCP ${port(at.http2) || '?'} ${state(open.http2)}`,
  ];
}
function relayButton(c, small = false, onError = null) {
  return h('button', { class: 'btn' + (small ? ' sm' : ''), disabled: !c.relay_available,
    title: c.relay_available ? 'Download the relay profile' : 'Apple relay is off',
    onClick: async event => {
      const button = event.currentTarget;
      button.disabled = true;
      try {
        const download = await api(`/api/clients/${encodeURIComponent(c.name)}/relay-download`);
        if (!download?.url || !download?.csrf) throw new Error('Reload the page and try again.');
        // A real HTTP download lets Safari hand .mobileconfig to Settings.
        const form = h('form', { method: 'POST', action: download.url, hidden: true }, h('input', { type: 'hidden', name: 'csrf', value: download.csrf }));
        document.body.append(form);
        form.submit();
        setTimeout(() => form.remove(), 1000);
      } catch (error) { if (onError) onError(error); else toast(error.message, 'err'); }
      finally { button.disabled = false; }
    } }, icon('download'), 'Apple relay');
}
