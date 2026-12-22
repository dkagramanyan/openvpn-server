'use strict';
/* Settings page: one pane per subject (deep link #/settings/<pane>), the network form's
   action bar with what is unsaved and what applying it takes, password, appearance.
   The OpenVPN and Relay pages show their own panes of the same network form. */

/* --------------------------------------------------------------- network */
// One form behind seven panes (addresses, OpenVPN profile address, VPN network, relay profile
// address, relay network, relay profiles, reverse proxy): everything the clients and the reverse proxy in front of this server need, saved with
// one request. `saved` is GET /api/network/settings, `relay` GET /api/relay/settings and
// `general` GET /api/settings. A page shows some of the panes (`shown`); the request still
// carries the others as they were saved. The form keeps what was last saved, so it can tell
// which shown panes have unsaved changes and what applying them takes: a VPN restart, or nothing more.
function networkForm(saved, relay, general, shown) {
  const gw = saved.gateway;
  const listText = list => (list || []).join(', ');
  const parseList = value => value.split(/[\s,]+/).filter(Boolean);
  const text = (value, attrs = {}) => h('input', { class: 'input', value: value || '', autocomplete: 'off', spellcheck: 'false', ...attrs });
  const group = (title, help, ...children) =>
    h('section', { class: 'settings-section' }, title ? h('h3', null, title) : null, help ? h('p', { class: 'small muted' }, help) : null, ...children);
  const checkField = (input, label, help) => h('div', { class: 'field' }, h('label', { class: 'check' }, input, label), help ? h('div', { class: 'help' }, help) : null);

  /* -- inputs ------------------------------------------------------------ */
  const domain = text(gw.domain, { placeholder: 'example.com' });
  const website = text(gw.openvpn_host);
  const vpnHost = text(general.remote.host);
  const vpnPorts = general.listen.map(listener => {
    const remote = general.remote.remotes.find(r => r.proto === listener.proto) || listener;
    return { proto: listener.proto, input: text(remote.port, { type: 'number', min: 1, max: 65535 }) };
  });
  const relayEnabled = h('input', { type: 'checkbox', checked: relay.enabled });
  const relayDevices = h('input', { type: 'checkbox', checked: !!relay.devices });
  const relayPhoneDNS = h('input', { type: 'checkbox', checked: !!relay.phone_dns });
  const relayLimit = text(relay.device_limit || 2, { type: 'number', min: 1, max: 100 });
  const relayInactive = text(String(relay.inactive_days ?? 30), { type: 'number', min: 0, max: 365 });
  // The relay URL as its host and port (one port for UDP and TCP).
  const relayAt = (() => { try { return relay.url ? new URL(relay.url) : null; } catch (_) { return null; } })();
  const relayHost = text(relayAt ? relayAt.hostname : '');
  const relayPort = text(relayAt ? (relayAt.port || '443') : '', { type: 'number', min: 1, max: 65535, placeholder: '8443' });
  // The relay's own DNS servers and guest-closed networks; null: OpenVPN's, shown as they are.
  const ownDNS = relay.dns_servers != null, ownBlocked = relay.guest_blocked != null;
  const relayDNS = text(listText(ownDNS ? relay.dns_servers : saved.dns_servers));
  const relayBlocked = text(listText(ownBlocked ? relay.guest_blocked : saved.routes));
  const sameAs = (input, own, inherited) => own || input.value.trim() !== listText(inherited) ? parseList(input.value) : null;
  const proxies = text(listText(saved.proxy_cidrs));
  const trusted = text(listText(gw.trusted_cidrs), { placeholder: 'e.g. 192.168.1.0/24, 10.8.0.0/24' });
  const vpn = {
    vpn_subnet: text(saved.vpn_subnet), guest_subnet: text(saved.guest_subnet),
    pool_first: text(saved.pool_first), pool_last: text(saved.pool_last),
    dns_servers: text(listText(saved.dns_servers)), routes: text(listText(saved.routes)),
  };

  // An empty field means "the usual value", shown as its placeholder.
  const defaults = () => {
    const d = domain.value.trim();
    return { website: d ? 'openvpn.' + d : '', vpnHost: d };
  };
  const value = (input, fallback) => input.value.trim() || fallback || '';
  const refresh = () => {
    const d = defaults();
    website.placeholder = d.website || 'openvpn.example.com';
    vpnHost.placeholder = d.vpnHost || 'vpn.example.com';
    relayHost.placeholder = d.vpnHost || 'relay.example.com';
  };
  [domain, website].forEach(input => input.addEventListener('input', refresh));

  /* -- the request body ---------------------------------------------------- */
  const collect = () => {
    const d = defaults();
    const websiteHost = value(website, d.website), profileHost = value(vpnHost, d.vpnHost);
    const relayName = value(relayHost, d.vpnHost), relayOrigin = relayName ? `https://${relayName}:${relayPort.value.trim() || '8443'}` : '';
    return {
      vpn_subnet: vpn.vpn_subnet.value.trim(), guest_subnet: vpn.guest_subnet.value.trim(),
      pool_first: vpn.pool_first.value.trim(), pool_last: vpn.pool_last.value.trim(),
      dns_servers: parseList(vpn.dns_servers.value), routes: parseList(vpn.routes.value),
      proxy_cidrs: parseList(proxies.value),
      gateway: { domain: domain.value.trim(), openvpn_host: websiteHost, trusted_cidrs: parseList(trusted.value) },
      relay: { enabled: relayEnabled.checked, url: relayOrigin, devices: relayDevices.checked, phone_dns: relayPhoneDNS.checked,
               dns_servers: sameAs(relayDNS, ownDNS, saved.dns_servers), guest_blocked: sameAs(relayBlocked, ownBlocked, saved.routes), device_limit: Number(relayLimit.value) || 2,
               inactive_days: relayInactive.value.trim() === '' ? 30 : Number(relayInactive.value) },
      remote: profileHost ? { host: profileHost, ports: Object.fromEntries(vpnPorts.map(p => [p.proto, Number(p.input.value)])) } : null,
    };
  };

  /* -- what is unsaved, and what it takes ------------------------------------ */
  // Each pane's share of the request body, and the part the VPN restart carries.
  const ALL_PARTS = {
    addresses: b => [b.gateway.domain, b.gateway.openvpn_host],
    remote: b => [b.remote],
    vpn: b => [b.vpn_subnet, b.guest_subnet, b.pool_first, b.pool_last, b.dns_servers, b.routes],
    relayAddress: b => [b.relay.url],
    relayNetwork: b => [b.relay.dns_servers, b.relay.guest_blocked, b.relay.phone_dns],
    relay: b => [b.relay.enabled, b.relay.devices, b.relay.device_limit, b.relay.inactive_days],
    gateway: b => [b.proxy_cidrs, b.gateway.trusted_cidrs],
  };
  const PARTS = Object.fromEntries(Object.entries(ALL_PARTS).filter(([k]) => shown.includes(k)));
  const snapshot = () => {
    const b = collect();
    return { parts: Object.fromEntries(Object.entries(PARTS).map(([k, f]) => [k, JSON.stringify(f(b))])),
             restart: JSON.stringify(ALL_PARTS.vpn(b)) };
  };
  let baseline = null;
  const changes = () => {
    const now = snapshot();
    return { panes: Object.keys(PARTS).filter(k => now.parts[k] !== baseline.parts[k]), restart: now.restart !== baseline.restart };
  };
  const listeners = [];
  let pending = false;
  const changed = () => {
    if (pending || !baseline) return;
    pending = true;
    queueMicrotask(() => { pending = false; const c = changes(); listeners.forEach(fn => fn(c)); });
  };
  const markSaved = () => { baseline = snapshot(); changed(); };

  /* -- address detection ---------------------------------------------------- */
  const detection = h('div', { class: 'detection-status', role: 'status' }, 'Detecting addresses…');
  const suggestionTargets = { proxy_cidrs: proxies };
  const loopbackOnly = input => parseList(input.value).every(v => ['127.0.0.1/32', '::1/128', '127.0.0.1'].includes(v));
  const detect = async () => {
    try {
      const found = await api('/api/network/discovery', { method: 'POST', body: collect() });
      const filled = [];
      for (const [key, suggestion] of Object.entries(found.suggestions)) {
        const input = suggestionTargets[key];
        if (!input || (input.value.trim() && !(input === proxies && loopbackOnly(input)))) continue;
        input.value = Array.isArray(suggestion.value) ? listText(suggestion.value) : suggestion.value;
        input.title = suggestion.source;
        filled.push(input.closest('.field').querySelector('label').textContent);
      }
      refresh();
      changed();
      detection.replaceChildren(
        h('strong', null, `Reverse proxy: ${found.gateway_ipv4 || 'not found'} · This server: ${found.server_ipv4 || 'not found'}`),
        h('p', { class: 'small muted' }, filled.length
          ? `Filled in: ${filled.join(', ')}. Check them, then save.`
          : 'Nothing changed. Filled fields are kept.'));
    } catch (error) {
      detection.textContent = 'Detection failed: ' + error.message;
    }
  };

  /* -- actions -------------------------------------------------------------- */
  const save = async () => {
    await api('/api/network/settings', { method: 'PUT', body: collect() });
    markSaved();
  };
  const restartVPN = async () => {
    await save();
    await api('/api/server/restart', { method: 'POST' });
    return 'Saved. The VPN is restarting. Clients reconnect by themselves.';
  };

  /* -- panes ---------------------------------------------------------------- */
  const portField = p => field(`Public ${p.proto.toUpperCase()} port`, p.input);
  const panes = {
    addresses: h('div', { class: 'stack' },
      group(null, 'Empty fields use the grey value.',
        h('div', { class: 'form cols' },
          field('Domain', domain),
          field('Website hostname', website, 'One-time links, Xray links and device enrolment (/p/, /s/, /acme/). OVPN_PROFILE_BASE_URL overrides it.')))),
    remote: h('div', { class: 'stack' },
      group(null, 'Empty: the domain from Settings → Public addresses.',
        h('div', { class: 'form cols' },
          field('VPN address in profiles', vpnHost, 'The server name OpenVPN profiles connect to.'),
          h('div', { class: 'form cols' }, ...vpnPorts.map(portField))))),
    // The relay's listeners and certificate are in the tiles of the Relay page.
    relayAddress: h('div', { class: 'stack' },
      group(null, 'Empty: the domain from Settings → Public addresses.',
        h('div', { class: 'form cols' },
          field('Relay address in profiles', relayHost, 'The server name relay profiles connect to. The relay certificate must include it.'),
          field('Public port (UDP and TCP)', relayPort, 'Forward this port on the router, UDP for HTTP/3 and TCP for HTTP/2.')))),
    relayNetwork: h('div', { class: 'stack' },
      group(null, 'Until you change them, these are the values of OpenVPN → VPN network.',
        h('div', { class: 'form cols' },
          field('DNS servers', relayDNS, 'The relay asks the first one for every name. Empty: the resolver of this server.'),
          field('Networks guests cannot reach', relayBlocked, 'Guests get the internet only. Private networks are always closed to them.')),
        checkField(relayPhoneDNS, 'Phones look up names through the relay',
          'New profiles only. The phone sends the relay site names, and the DNS servers above answer them. Some apps that do not use TLS, such as SSH apps, may then need an IP address in place of a name.'))),
    relay: h('div', { class: 'stack' },
      group(null, null,
        h('div', { class: 'form' },
          checkField(relayEnabled, 'Offer relay profiles', 'Clients can download a relay profile on their page, by link, email or the Telegram bot.'),
          checkField(relayDevices, 'One device per profile',
            'A copied profile does not work on another device. A new install takes a new slot, so remove the old device first, and delete its profile on the phone.')),
        h('div', { class: 'form cols' },
          field('Configs per client', relayLimit, 'Relay and Xray devices together. A client page can change it.'),
          field('Remove devices not used for (days)', relayInactive, 'This frees the slot. 0: never.')))),
    vpn: h('div', { class: 'stack' },
      group(null, 'Static client addresses must stay inside the subnet.',
        h('div', { class: 'form cols' },
          field('VPN subnet', vpn.vpn_subnet), field('Guest subnet', vpn.guest_subnet, 'Inside the VPN subnet. One address per guest device.'),
          field('First pool address', vpn.pool_first), field('Last pool address', vpn.pool_last),
          field('DNS servers', vpn.dns_servers, 'Guests can reach these for name lookups. The relay asks the first one.'),
          field('Pushed routes', vpn.routes, 'Networks full-access clients reach through the VPN.')))),
    gateway: h('div', { class: 'stack' },
      group(null, 'The proxy in front of port 8080 (Zoraxy, nginx).',
        h('div', { class: 'form cols' },
          field('Proxy addresses', proxies, 'The proxy’s source address as this server sees it. Only these may set the client address.'),
          field('Trusted networks', trusted,
            'Through the proxy, admin pages and 3x-ui answer only these networks. One-time links answer everyone. Empty: links only.')),
        detection,
        h('div', null, h('button', { class: 'btn', type: 'button', onClick: detect }, 'Detect addresses')))),
  };
  Object.values(panes).forEach(pane => ['input', 'change', 'click'].forEach(type => pane.addEventListener(type, changed)));
  refresh();
  baseline = snapshot();      // before detection: what it fills in counts as unsaved
  if (shown.includes('gateway')) detect();
  return { panes, save, restartVPN, restarts: shown.includes('vpn'), changes: () => changes(), onChange: fn => listeners.push(fn), markSaved };
}

// The network form's action bar (what is unsaved, what applying it takes, Save, Discard) and the
// question before leaving the page with unsaved changes. `titles(ids)` names the panes,
// `stay(href)` handles a link that stays on this page (true: handled), `onUpdate(changes)` runs
// after each change. The VPN restart button is there only when the form shows the VPN network.
function networkBar(form, titles, stay, onUpdate) {
  const status = h('div', { class: 'settings-bar-status', role: 'status', 'aria-live': 'polite' });
  let lastSaid = '';
  const busy = fn => async event => {
    const buttons = bar.querySelectorAll('button');
    buttons.forEach(b => { b.disabled = true; });
    try { const said = await fn(event); if (said) { toast(said, 'ok'); lastSaid = said; } }
    catch (error) { toast(error.message, 'err'); lastSaid = error.message; }
    finally { buttons.forEach(b => { b.disabled = false; }); update(form.changes()); }
  };
  const saveBtn = h('button', { class: 'btn', type: 'button', onClick: busy(async () => { await form.save(); return 'Saved.'; }) }, 'Save');
  const restartBtn = form.restarts ? h('button', { class: 'btn', type: 'button', onClick: busy(form.restartVPN) }, 'Save and restart VPN') : null;
  const discardBtn = h('button', { class: 'btn ghost', type: 'button', onClick: async () => {
    if (!await confirmDialog('Discard changes', 'Drop unsaved changes in ' + titles(form.changes().panes) + '?', 'Discard', true)) return;
    form.markSaved(); renderView();
  } }, 'Discard');
  const bar = h('div', { class: 'settings-bar' }, status, h('div', { class: 'settings-bar-actions' }, discardBtn, saveBtn, restartBtn));
  const update = c => {
    const dirty = c.panes.length > 0;
    if (onUpdate) onUpdate(c);
    bar.classList.toggle('dirty', dirty);
    discardBtn.hidden = !dirty;
    saveBtn.disabled = !dirty;
    // The button that does what the changes need is the primary one.
    saveBtn.classList.toggle('primary', dirty && !c.restart);
    if (restartBtn) restartBtn.classList.toggle('primary', c.restart);
    if (!dirty) {
      setChildren(status, h('strong', null, 'All changes saved'), lastSaid ? h('span', { class: 'small muted' }, lastSaid) : null);
      return;
    }
    lastSaid = '';
    const needs = [];
    if (c.restart) needs.push(h('span', { class: 'need-chip restart' }, 'Needs a VPN restart'));
    if (!needs.length) needs.push(h('span', { class: 'need-chip' }, 'Save applies it'));
    status.replaceChildren(h('strong', null, 'Unsaved: ' + titles(c.panes)), h('div', { class: 'row needs' }, needs));
  };
  form.onChange(update);
  update(form.changes());

  /* -- unsaved changes: ask before leaving the page -- */
  const dirtyNow = () => bar.isConnected && form.changes().panes.length > 0;
  const guardClick = async event => {
    if (!bar.isConnected) { cleanup(); return; }
    const a = event.target.closest('a[href^="#/"]');
    if (!a || !dirtyNow()) return;
    const href = a.getAttribute('href');
    event.preventDefault(); event.stopPropagation();
    if (stay && stay(href)) return;   // staying on this page keeps the changes
    if (await confirmDialog('Leave without saving?', 'Unsaved changes in ' + titles(form.changes().panes) + ' are lost.', 'Leave', true)) {
      cleanup(); go(href);
    }
  };
  const guardUnload = event => { if (dirtyNow()) { event.preventDefault(); event.returnValue = ''; } else if (!bar.isConnected) cleanup(); };
  const cleanup = () => { document.removeEventListener('click', guardClick, true); window.removeEventListener('beforeunload', guardUnload); };
  document.addEventListener('click', guardClick, true);
  window.addEventListener('beforeunload', guardUnload);
  return bar;
}

// The network form's panes of the OpenVPN or the Relay page, in one card with the action bar.
// panes: [[id, title], ...]
function networkSettingsCard(panes, title) {
  const body = h('div', { class: 'settings-pane-body network-settings' }, h('div', { class: 'small muted' }, 'Loading…'));
  const el = h('div', { class: 'card settings-pane' }, h('div', { class: 'settings-pane-head' }, h('h2', null, title)), body);
  (async () => {
    let general, relay, network;
    try {
      [general, relay, network] = await Promise.all([api('/api/settings'), api('/api/relay/settings'), api('/api/network/settings')]);
    } catch (e) { body.replaceChildren(h('div', { class: 'empty' }, e.message)); return; }
    const form = networkForm(network, relay, general, panes.map(p => p[0]));
    const titles = ids => ids.map(id => panes.find(p => p[0] === id)[1]).join(', ');
    body.replaceChildren(h('div', { class: 'stack' }, panes.map(([id, name]) => h('section', { class: 'settings-section' }, h('h3', null, name), form.panes[id]))));
    el.append(networkBar(form, titles, href => href === location.hash));
  })();
  return el;
}


/* ------------------------------------------------------------------ page */
// What each pane is for, and what saving it takes ("needs"): shown in the sub-navigation and the pane header.
// OpenVPN, relay and Xray settings are on their own pages (OpenVPN, Relay, 3x-ui).
const SETTINGS_PANES = [
  { id: 'addresses', title: 'Public addresses', hint: 'Domain and website hostname', form: true, needs: ['profiles'] },
  { id: 'gateway', title: 'Reverse proxy', hint: 'Proxy addresses, trusted networks', form: true, needs: [] },
  { id: 'telegram', title: 'Telegram', hint: 'Bot token and your chat', needs: ['own'] },
  { id: 'email', title: 'Email', hint: 'Mail server for sending links', needs: ['own'] },
  { id: 'router', title: 'Router', hint: 'Traffic by podkop section', needs: ['own'] },
  { id: 'account', title: 'Account', hint: 'Password, appearance, version', needs: ['own'] },
];
const SETTINGS_NEEDS = {
  restart: ['Applies after a VPN restart', 'restart'],
  profiles: ['Applies to new profile downloads', 'profiles'],
  own: ['Has its own Save button', 'own'],
};

function settingsView(el) {
  const body = h('div', { class: 'settings-layout' }, h('div', { class: 'small muted' }, 'Loading…'));
  el.append(topbar('Settings', null), body);
  (async () => {
    let general, relay, network;
    try {
      [general, relay, network] = await Promise.all([api('/api/settings'), api('/api/relay/settings'), api('/api/network/settings')]);
    } catch (e) { body.replaceChildren(h('div', { class: 'empty' }, e.message)); toast(e.message, 'err'); return; }
    const form = networkForm(network, relay, general, SETTINGS_PANES.filter(p => p.form).map(p => p.id));
    const panes = {
      addresses: form.panes.addresses,
      gateway: form.panes.gateway,
      telegram: telegramCard(),
      email: mailCard(),
      router: routerCard(),
      account: h('div', { class: 'stack' }, h('div', { class: 'grid two' }, passwordCard(), appearanceCard()),
        card('About', h('dl', { class: 'kv' },
          h('dt', null, 'UI version'), h('dd', null, general.version),
          h('dt', null, 'Signed in as'), h('dd', null, state.user.username),
          h('dt', null, 'Poll interval'), h('dd', null, `${general.poll_interval} s`),
          h('dt', null, '2FA issuer'), h('dd', null, general.tfa_issuer)))),
    };

    /* -- navigation: a list on wide screens, a menu on narrow ones -- */
    const stored = (() => { try { return localStorage.getItem('settings-pane'); } catch (_) { return null; } })();
    const known = id => SETTINGS_PANES.some(p => p.id === id);
    let current = known(state.route.param) ? state.route.param : known(stored) ? stored : 'addresses';
    const navButtons = {};
    const nav = h('nav', { class: 'settings-nav', 'aria-label': 'Settings sections' }, SETTINGS_PANES.map(p => {
      navButtons[p.id] = h('button', { type: 'button', class: 'settings-nav-item', onClick: () => show(p.id) },
        h('span', { class: 'settings-nav-title' }, p.title, h('span', { class: 'dirty-dot', title: 'Unsaved changes', hidden: true })),
        h('span', { class: 'settings-nav-hint' }, p.hint));
      return navButtons[p.id];
    }));
    const picker = h('select', { class: 'input settings-picker', 'aria-label': 'Settings section', onChange: e => show(e.target.value) },
      SETTINGS_PANES.map(p => h('option', { value: p.id }, p.title)));
    const header = h('div', { class: 'settings-pane-head' });
    const content = h('div', { class: 'settings-pane-body network-settings' });

    /* -- the action bar of the network form -- */
    const paneTitles = ids => ids.map(id => SETTINGS_PANES.find(p => p.id === id).title).join(', ');
    const staySub = href => {
      const sub = href.match(/^#\/settings(?:\/([\w-]+))?$/);
      if (sub && sub[1] && known(sub[1])) show(sub[1]);
      return !!sub;
    };
    const bar = networkBar(form, paneTitles, staySub, c => {
      SETTINGS_PANES.forEach(p => { navButtons[p.id].querySelector('.dirty-dot').hidden = !c.panes.includes(p.id); });
      [...picker.options].forEach(o => { const p = SETTINGS_PANES.find(q => q.id === o.value); o.textContent = p.title + (c.panes.includes(p.id) ? ' •' : ''); });
    });

    const show = id => {
      current = id;
      state.route.param = id;     // a re-render (Discard) opens the same pane
      const p = SETTINGS_PANES.find(q => q.id === id);
      Object.entries(navButtons).forEach(([key, b]) => { b.classList.toggle('active', key === id); b.setAttribute('aria-current', key === id ? 'page' : 'false'); });
      picker.value = id;
      header.replaceChildren(h('h2', null, p.title), h('p', { class: 'small muted' }, p.hint),
        h('div', { class: 'row needs' }, p.needs.map(n => h('span', { class: 'need-chip ' + SETTINGS_NEEDS[n][1] }, SETTINGS_NEEDS[n][0]))));
      content.replaceChildren(panes[id]);
      bar.hidden = !p.form;
      try { localStorage.setItem('settings-pane', id); } catch (_) { /* private mode */ }
      history.replaceState(null, '', '#/settings/' + id);
    };
    body.replaceChildren(nav, h('div', { class: 'settings-main' }, picker, h('div', { class: 'card settings-pane' }, header, content, bar)));
    show(current);
  })();
  return null;
}

function passwordCard() {
  const current = h('input', { class: 'input', type: 'password', autocomplete: 'current-password' });
  const password = h('input', { class: 'input', type: 'password', autocomplete: 'new-password', minlength: 8 });
  const repeat = h('input', { class: 'input', type: 'password', autocomplete: 'new-password' });
  const change = async () => {
    if (password.value !== repeat.value) { toast('Passwords do not match', 'err'); return; }
    await withToast(api('/api/me/password', { method: 'POST', body: { current: current.value, new: password.value } }), 'Password changed');
    current.value = password.value = repeat.value = '';
  };
  return card('Change password', h('div', { class: 'form' },
    field('Current password', current), field('New password', password, 'At least 8 characters'), field('Repeat new password', repeat),
    h('div', null, h('button', { class: 'btn primary', onClick: () => change().catch(() => {}) }, 'Change password'))));
}

function appearanceCard() {
  const theme = h('div', { class: 'seg' });
  const current = localStorage.getItem('theme') || 'system';
  for (const t of ['system', 'light', 'dark']) {
    theme.append(h('button', { class: t === current ? 'active' : '', onClick: e => {
      localStorage.setItem('theme', t); applyTheme();
      theme.querySelectorAll('button').forEach(b => b.classList.toggle('active', b === e.currentTarget));
    } }, t));
  }
  return card('Appearance', h('div', { class: 'row' }, theme));
}

// The 3x-ui page: the Xray settings and the panel log. The panel opens in a new tab.
function xuiView(el) {
  el.append(topbar('3x-ui', 'Xray for clients',
    state.user.xui_url ? h('a', { class: 'btn', href: state.user.xui_url, target: '_blank', rel: 'noopener', title: 'Trusted networks only' }, 'Open the 3x-ui panel ↗') : null),
    h('div', { class: 'stack' }, card('Settings', xrayCard()),
      logsCard([{ label: '3x-ui', source: 'xui' }], 'The 3x-ui panel log, with the warnings and errors of Xray. The Xray access log is off. Times are when this service read the lines.')));
  return null;
}

// Xray through 3x-ui: the protocols (inbounds) every client's link holds, and new ones made here.
const XRAY_PRESETS = [['reality', 'VLESS REALITY', 8445, 'TCP', 'The usual choice. Looks like a visit to a known website.'],
  ['xhttp', 'VLESS XHTTP', 8447, 'TCP', 'For networks that cut REALITY over plain TCP.'],
  ['hysteria2', 'Hysteria2', 8446, 'UDP', 'Fast on weak Wi-Fi and mobile. Uses the relay certificate.']];
function xrayCard() {
  const body = h('div', { class: 'stack' }, h('div', { class: 'small muted' }, 'Loading…'));
  const udp = i => ['hysteria', 'tuic', 'wireguard'].includes(i.protocol);
  // keep: what is set on the page but not saved yet ({ on, boxes: { id: on } }), when a protocol was added.
  const load = async keep => {
    let info;
    try { info = await api('/api/xray/settings'); } catch (e) { setChildren(body, h('div', { class: 'notice', role: 'alert' }, e.message)); return; }
    const on = h('input', { type: 'checkbox', checked: keep ? keep.on : info.enabled });
    const rows = info.inbounds.map(i => ({ i, box: h('input', { type: 'checkbox', checked: keep?.boxes[i.id] ?? info.inbound_ids.includes(i.id) }) }));
    // The order chosen before stays; new ones go to the end. Without an answer of 3x-ui there are no toggles.
    const chosen = () => info.error ? info.inbound_ids : info.inbound_ids.filter(id => rows.some(r => r.i.id === id && r.box.checked))
      .concat(rows.filter(r => r.box.checked && !info.inbound_ids.includes(r.i.id)).map(r => r.i.id));
    const kind = h('select', { class: 'input' }, XRAY_PRESETS.map(([v, l]) => h('option', { value: v }, l)));
    const port = h('input', { class: 'input', type: 'number', min: 1, max: 65535 }), help = h('div', { class: 'help' });
    const preset = () => { const p = XRAY_PRESETS.find(x => x[0] === kind.value); port.value = p[2]; help.textContent = `${p[4]} Forward this port (${p[3]}) on the router.`; };
    kind.addEventListener('change', preset); preset();
    const add = h('button', { class: 'btn', disabled: !!info.error, onClick: async () => {
      if (!port.reportValidity()) return;
      add.disabled = true;
      try { await withToast(api('/api/xray/protocols', { method: 'POST', body: { kind: kind.value, port: Number(port.value) } }), 'Protocol added'); await load({ on: on.checked, boxes: Object.fromEntries(rows.map(r => [r.i.id, r.box.checked])) }); }
      catch (_) { add.disabled = false; }
    } }, 'Add');
    setChildren(body,
      info.error ? h('div', { class: 'notice', role: 'alert' }, info.error) : null,
      h('label', { class: 'check' }, on, 'Offer Xray to clients'),
      h('p', { class: 'small muted', style: 'margin:0' }, 'Each client has one link for Happ, INCY or v2RayTun. It holds the protocols below. Xray gives internet only: private ranges and this server’s networks are blocked.'),
      h('div', { class: 'field' }, h('span', { class: 'label' }, 'Protocols'),
        rows.length ? h('div', { class: 'check-list' }, rows.map(({ i, box }) => h('label', { class: 'check-card' }, box, h('span', null, h('b', null, i.title),
          h('span', { class: 'small muted' }, `${udp(i) ? 'UDP' : 'TCP'} port ${i.port}${i.remark && !i.title.includes(i.remark) ? ' · ' + i.remark : ''}${i.enable === false ? ' · off in 3x-ui' : ''}`)))))
          : h('div', { class: 'small muted' }, 'None yet. Add one below.')),
      h('div', { class: 'row' }, h('button', { class: 'btn primary', onClick: async () => {
        try {
          await withToast(api('/api/xray/settings', { method: 'PUT', body: { enabled: on.checked, inbound_ids: chosen() } }), 'Xray settings saved');
          await load();
        } catch (_) {}
      } }, 'Save')),
      h('div', { class: 'field' }, h('span', { class: 'label' }, 'Add a protocol'),
        h('div', { class: 'row', style: 'align-items:flex-end' }, field('Type', kind), field('Port', port), add), help),
      h('p', { class: 'small muted', style: 'margin:0' }, 'Panel login: printed once in docker compose logs xui. Address: XUI_LISTEN, port XUI_PORT.'));
  };
  load();
  return body;
}

// The mail server that sends clients their links (Send by email on the client page). The password is never shown again.
function mailCard() {
  const body = h('div', { class: 'stack' }, h('div', { class: 'small muted' }, 'Loading…'));
  const render = info => {
    const host = h('input', { class: 'input', value: info.host, placeholder: 'smtp.example.com', spellcheck: 'false', 'aria-label': 'SMTP server' });
    const port = h('input', { class: 'input', inputmode: 'numeric', value: info.port, 'aria-label': 'Port', style: 'max-width:7rem' });
    const security = h('select', { class: 'input' }, [['starttls', 'STARTTLS (port 587)'], ['tls', 'TLS (port 465)'], ['none', 'None']]
      .map(([v, l]) => h('option', { value: v, selected: v === info.security }, l)));
    const username = h('input', { class: 'input', value: info.username, autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Login' });
    const password = h('input', { class: 'input', type: 'password', autocomplete: 'new-password', 'aria-label': 'Password',
      placeholder: info.password_set ? 'Saved. Leave empty to keep it.' : 'Mailbox or app password' });
    const sender = h('input', { class: 'input', value: info.sender, placeholder: 'vpn@example.com', spellcheck: 'false', 'aria-label': 'Sender address' });
    const senderName = h('input', { class: 'input', value: info.sender_name, placeholder: 'VPN', 'aria-label': 'Sender name' });
    const testTo = h('input', { class: 'input', type: 'email', placeholder: 'your address', 'aria-label': 'Test address', style: 'max-width:16rem' });
    const save = async () => {
      try {
        render(await withToast(api('/api/mail/settings', { method: 'PUT', body: { host: host.value.trim(), port: Number(port.value) || 587,
          security: security.value, username: username.value.trim(), password: password.value ? password.value : null,
          sender: sender.value.trim(), sender_name: senderName.value.trim() } }), 'Email settings saved'));
      } catch (_) {}
    };
    setChildren(body,
      h('p', { class: 'small muted', style: 'margin:0' }, info.configured ? good('Set up')
        : 'Your mail provider’s SMTP server with an app password. This server needs outgoing access to its port.'),
      h('div', { class: 'row', style: 'align-items:flex-end' }, field('SMTP server', host), field('Port', port), field('Encryption', security)),
      h('div', { class: 'row', style: 'align-items:flex-end' }, field('Login', username), field('Password', password)),
      h('div', { class: 'row', style: 'align-items:flex-end' }, field('Sender address', sender), field('Sender name', senderName)),
      h('div', { class: 'row' }, h('button', { class: 'btn primary', onClick: save }, 'Save')),
      h('div', { class: 'row', style: 'gap:8px' }, testTo, h('button', { class: 'btn', onClick: async () => {
        try { await withToast(api('/api/mail/test', { method: 'POST', body: { to: testTo.value.trim() } }), 'Test email sent'); } catch (_) {}
      } }, 'Send test email')));
  };
  api('/api/mail/settings').then(render, e => setChildren(body, h('div', { class: 'notice', role: 'alert' }, e.message)));
  return body;
}

// The Telegram bot: its token (never shown again) and the admin chat that gets access requests.
function telegramCard() {
  const body = h('div', { class: 'stack' }, h('div', { class: 'small muted' }, 'Loading…'));
  const render = info => {
    const token = h('input', { class: 'input', type: 'password', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Bot token',
      placeholder: info.configured ? (info.token_from_env ? 'From .env. Paste one to replace it.' : 'Saved. Leave empty to keep it.') : 'Token from @BotFather' });
    const chat = h('input', { class: 'input', inputmode: 'numeric', value: info.admin_chat_id ?? '', placeholder: 'e.g. 123456789', 'aria-label': 'Your chat ID' });
    const save = async tokenValue => {
      const id = chat.value.trim();
      if (id && !/^-?\d+$/.test(id)) { toast('The chat ID is a number', 'err'); return; }
      try {
        render(await withToast(api('/api/telegram/settings', { method: 'PUT', body: { token: tokenValue, admin_chat_id: id ? Number(id) : null } }), 'Telegram settings saved'));
      } catch (_) {}
    };
    setChildren(body,
      h('p', { class: 'small muted', style: 'margin:0' }, info.configured
        ? [good('On'), ' ', info.bot_username ? h('a', { href: `https://t.me/${info.bot_username}`, target: '_blank', rel: 'noopener' }, '@' + info.bot_username) : '(connecting…)']
        : 'Create a bot with @BotFather (/newbot) and paste its token. This server needs outgoing HTTPS to api.telegram.org.'),
      field('Bot token', token),
      field('Your chat ID', chat, 'Gets access requests and new links. Send /start to the bot: it replies with your ID.'),
      h('div', { class: 'row' },
        h('button', { class: 'btn primary', onClick: () => save(token.value.trim() ? token.value.trim() : null) }, 'Save'),
        h('button', { class: 'btn', onClick: async () => { try { await withToast(api('/api/telegram/test', { method: 'POST', body: {} }), 'Test message sent'); } catch (_) {} } }, 'Send test message'),
        info.configured && !info.token_from_env ? h('button', { class: 'btn danger', onClick: async () => {
          if (await confirmDialog('Remove the bot token', 'The bot stops answering until you save a token.', 'Remove', true)) save('');
        } }, 'Remove token') : null),
      botAdmins());
  };
  // Bot admins: Telegram accounts that add users in the bot and manage the users they added.
  const botAdmins = () => {
    const list = h('div', { class: 'stack', style: 'gap:6px' }, h('div', { class: 'small muted' }, 'Loading…'));
    const account = h('input', { class: 'input', placeholder: '@username or Telegram ID', 'aria-label': 'Bot admin', style: 'max-width:16rem' });
    const draw = r => setChildren(list, r.admins.length ? r.admins.map(a => h('div', { class: 'row', style: 'gap:10px;align-items:center' },
      h('span', null, a.username ? '@' + a.username : 'ID ' + a.telegram_id),
      h('span', { class: 'small muted' }, (a.telegram_id ? (a.username ? `linked${a.name ? ' · ' + a.name : ''}` : 'by ID') : 'not linked (sends /start to link)') + ` · ${a.clients} client${a.clients === 1 ? '' : 's'}`),
      h('button', { class: 'btn sm danger', onClick: async () => {
        if (await confirmDialog('Remove bot admin', `${a.username ? '@' + a.username : a.telegram_id} can no longer add or manage users. Their clients stay.`, 'Remove', true))
          try { draw(await withToast(api(`/api/telegram/admins/${a.id}`, { method: 'DELETE' }), 'Bot admin removed')); } catch (_) {}
      } }, 'Remove'))) : [h('div', { class: 'small muted' }, 'None')]);
    const add = async () => {
      if (!account.value.trim()) return;
      try { draw(await withToast(api('/api/telegram/admins', { method: 'POST', body: { account: account.value.trim() } }), 'Bot admin added')); account.value = ''; } catch (_) {}
    };
    api('/api/telegram/admins').then(draw, e => setChildren(list, h('div', { class: 'small muted' }, e.message)));
    return h('div', { class: 'stack', style: 'gap:8px;margin-top:8px' },
      h('strong', null, 'Bot admins'),
      h('p', { class: 'small muted', style: 'margin:0' }, 'They add users in the bot and manage only the users they added. Your chat manages every client.'),
      list,
      h('div', { class: 'row', style: 'gap:8px' }, account, h('button', { class: 'btn', onClick: add }, 'Add')));
  };
  api('/api/telegram/settings').then(render, e => setChildren(body, h('div', { class: 'notice', role: 'alert' }, e.message)));
  return body;
}
