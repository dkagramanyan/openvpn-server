'use strict';
/* Statistics: everything chart-like about the traffic of all clients. */

// The loaded series as a CSV file: one row per bucket, both directions, total and per source.
function exportCsv(data) {
  const cols = ['bytes_out', 'bytes_in', 'vpn_out', 'vpn_in', 'relay_out', 'relay_in'];
  const lines = [['time', 'download', 'upload', 'openvpn_download', 'openvpn_upload', 'relay_download', 'relay_upload'].join(',')]
    .concat(data.series.map(p => [new Date(p.ts * 1000).toISOString(), ...cols.map(k => p[k] || 0)].join(',')));
  const url = URL.createObjectURL(new Blob([lines.join('\n') + '\n'], { type: 'text/csv' }));
  const a = h('a', { href: url, download: `traffic-${rangeLabel(state.range).replace(/[^\w-]+/g, '-')}.csv`, hidden: true });
  document.body.append(a); a.click();
  setTimeout(() => { a.remove(); URL.revokeObjectURL(url); }, 1000);
}

const WEEKDAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
// 7 weekdays x 24 hours of this browser's clock; the accent's opacity follows the traffic.
function heatmap(heat) {
  const max = Math.max(0, ...heat.flat());
  if (!max) return h('div', { class: 'empty' }, 'No traffic in the last 7 days');
  const grid = h('div', { class: 'heat', role: 'img', 'aria-label': 'Traffic by weekday and hour, last 7 days' });
  heat.forEach((row, d) => {
    grid.append(h('span', { class: 'heat-day small muted' }, WEEKDAYS[d]));
    row.forEach((v, hr) => {
      const cell = h('i', { class: v ? '' : 'zero', title: `${WEEKDAYS[d]} ${String(hr).padStart(2, '0')}:00–${String(hr + 1).padStart(2, '0')}:00 · ${fmtBytes(v)}` });
      if (v) cell.style.setProperty('--a', (0.12 + 0.88 * v / max).toFixed(2));
      grid.append(cell);
    });
  });
  grid.append(h('span'), ...[0, 6, 12, 18, 23].map(hr => h('span', { class: 'heat-hour small muted', 'data-h': hr }, String(hr).padStart(2, '0'))));
  return grid;
}
// Columns of the clients with traffic on each of the last 14 days.
function dailyClients(days) {
  const max = Math.max(1, ...days.map(d => d.clients));
  const peak = days.reduce((a, b) => b.clients > a.clients ? b : a, days[0]);
  const avg = days.reduce((n, d) => n + d.clients, 0) / days.length;
  return h('div', null,
    h('div', { class: 'vbars', role: 'img', 'aria-label': 'Active clients per day, last 14 days' }, days.map(d => {
      const col = h('i', { title: `${fmtDate(d.ts)} · ${plural(d.clients, 'client')}` });
      col.style.setProperty('--h', Math.max(2, d.clients / max * 100).toFixed(1) + '%');
      return col;
    })),
    h('p', { class: 'small muted card-note' }, peak.clients ? `average ${avg.toFixed(1)} a day · peak ${peak.clients} on ${new Date(peak.ts * 1000).toLocaleDateString([], { weekday: 'short', day: 'numeric', month: 'short' })}` : 'No traffic in the last 14 days'));
}

function statisticsView(el) {
  const sectionsBox = sectionsCard('/api/sections', { clients: true });
  let data = null, src = 'all';
  const body = h('div', { class: 'stack' });
  const exportBtn = h('button', { class: 'btn', disabled: true, onClick: () => data && exportCsv(data) }, icon('download'), 'Export CSV');
  el.append(topbar('Statistics', 'Traffic, usage and channels · all clients', rangeControl(load), exportBtn), body);
  const throughputTile = h('div', { class: 'tile-slot' }), onlineTile = h('div', { class: 'tile-slot' });
  const sourceSeg = h('div', { class: 'chips', role: 'group', 'aria-label': 'Traffic source' }, SOURCES.map(([v, label]) =>
    h('button', { class: 'chip-btn' + (v === src ? ' active' : ''), 'aria-pressed': String(v === src), onClick: e => {
      src = v;
      sourceSeg.querySelectorAll('button').forEach(b => { b.classList.toggle('active', b === e.currentTarget); b.setAttribute('aria-pressed', String(b === e.currentTarget)); });
      draw();
    } }, label)));
  const kpi = h('div', { class: 'grid kpi' });
  const hourEl = h('div'), rangeEl = h('div'), top = h('div'), channels = h('div'), rej = h('div'), heatEl = h('div'), dailyEl = h('div');
  const hourTitle = h('h2'), topTitle = h('h2'), rangeTitle = h('h2'), channelTitle = h('h2');
  let hourChart = null, rangeChart = null;
  body.append(kpi,
    h('section', { class: 'card' }, h('div', { class: 'card-h' }, rangeTitle, sourceSeg), h('div', { class: 'card-b' }, rangeEl)),
    h('div', { class: 'grid two' },
      h('section', { class: 'card' }, h('div', { class: 'card-h' }, h('h2', null, 'Busiest hours · last 7 days'), h('span', { class: 'small muted' }, 'darker = more traffic')), h('div', { class: 'card-b' }, heatEl)),
      h('section', { class: 'card' }, h('div', { class: 'card-h' }, topTitle), h('div', { class: 'card-b' }, top))),
    h('div', { class: 'grid two' },
      h('section', { class: 'card' }, h('div', { class: 'card-h' }, hourTitle), h('div', { class: 'card-b' }, hourEl)),
      h('section', { class: 'card' }, h('div', { class: 'card-h' }, h('h2', null, 'Active clients per day · 14 days')), h('div', { class: 'card-b' }, dailyEl))),
    h('section', { class: 'card' }, h('div', { class: 'card-h' }, channelTitle), h('div', { class: 'card-b' }, channels)),
    sectionsBox.card, rej);

  function renderLive(live) {
    const relay = live.relay || [], on = onlineClients(live);
    const down = live.rate_out + relay.reduce((n, c) => n + c.rate_down, 0), up = live.rate_in + relay.reduce((n, c) => n + c.rate_up, 0);
    const last = data ? data.hour.slice(-30).map(p => (p.bytes_out + p.bytes_in) / 60) : [];
    throughputTile.replaceChildren(tile('Throughput now', [fmtBits(down), h('small', null, '↓')], `↑ ${fmtBits(up)} · OpenVPN and relay`, last.length > 1 ? sparkline(last) : null));
    const vpn = [...on.values()].filter(v => v.vpn).length, rel = [...on.values()].filter(v => v.relay).length;
    onlineTile.replaceChildren(tile('Online now', [live.connected || live.relay_ready ? on.size : '—', data ? h('small', null, `of ${data.counts.valid}`) : null],
      `OpenVPN ${vpn}${live.connected ? '' : ' (unreachable)'} · relay ${rel}${live.relay_ready ? '' : ' (unreachable)'}`));
  }
  function draw() {
    if (!data) return;
    const t = data.totals, rl = rangeLabel(state.range), pick = (p, dir) => trafficOf(p, dir, src);
    const what = src === 'all' ? '' : ' · ' + SOURCES.find(x => x[0] === src)[1];
    const hourOpts = { ts: data.hour.map(p => p.ts), series: [{ label: 'Download', cls: 's1', values: data.hour.map(p => pick(p, 'out') / 60) }, { label: 'Upload', cls: 's2', values: data.hour.map(p => pick(p, 'in') / 60) }], fmtY: fmtBits, fmtX: fmtTime, fmtXFull: ts => fmtTime(ts), height: 200, aria: 'Throughput in the last hour' };
    const bucket = data.bucket;
    const fmtX = bucket >= 86400 ? fmtDate : bucket >= 3600 ? ts => new Date(ts * 1000).toLocaleString([], { weekday: 'short', hour: '2-digit' }) : fmtTime;
    const rangeOpts = { ts: data.series.map(p => p.ts), series: [{ label: 'Download', cls: 's1', values: data.series.map(p => pick(p, 'out')) }, { label: 'Upload', cls: 's2', values: data.series.map(p => pick(p, 'in')) }], fmtY: v => fmtBytes(v, 0), fmtX, fmtXFull: bucket >= 86400 ? fmtDate : fmtDateTime, height: 240, aria: 'Traffic per ' + (bucket >= 86400 ? 'day' : bucket >= 3600 ? 'hour' : '10 minutes') };
    if (!hourChart) { hourChart = lineChart(hourEl, hourOpts); rangeChart = lineChart(rangeEl, rangeOpts); }
    else { hourChart.update(hourOpts); rangeChart.update(rangeOpts); }
    hourTitle.textContent = 'Throughput · last 60 minutes' + what;
    topTitle.textContent = 'Top clients · ' + rl + what;
    rangeTitle.textContent = 'Traffic · ' + rl + what;
    channelTitle.textContent = 'By channel · ' + rl;
    const share = (part, all) => all ? ` (${Math.round(part / all * 100)}%)` : '';
    kpi.replaceChildren(onlineTile,
      tile('Download · ' + rl, fmtBytes(t.bytes_out), `OpenVPN ${fmtBytes(t.vpn.bytes_out)} · relay ${fmtBytes(t.relay.bytes_out)}`, sparkline(data.series.map(p => p.bytes_out).slice(-24))),
      tile('Upload · ' + rl, fmtBytes(t.bytes_in), `OpenVPN ${fmtBytes(t.vpn.bytes_in)} · relay ${fmtBytes(t.relay.bytes_in)}`, sparkline(data.series.map(p => p.bytes_in).slice(-24))),
      throughputTile);
    const all = t.bytes_in + t.bytes_out;
    channels.replaceChildren(
      bars([['OpenVPN', t.vpn], ['Apple relay', t.relay]].map(([label, v]) => ({ label, value: v.bytes_in + v.bytes_out, title: `↓ ${fmtBytes(v.bytes_out)} · ↑ ${fmtBytes(v.bytes_in)}` + share(v.bytes_in + v.bytes_out, all) })), { empty: 'No traffic in this period' }),
      h('p', { class: 'small muted card-note' }, `${plural(t.clients, 'active client')}: ${fmtNum(t.vpn_clients)} over OpenVPN, ${fmtNum(t.relay_clients)} over the relay · ${plural(t.vpn_visits, 'OpenVPN visit')}, ${plural(t.relay_sessions, 'relay session')}. Xray traffic is not recorded.`));
    top.replaceChildren(bars(data.top.map(c => ({ label: clientLabel(c.name), value: pick(c, 'in') + pick(c, 'out'), href: c.name.includes('#') ? null : '#/clients/' + encodeURIComponent(c.name), title: `↓ ${fmtBytes(pick(c, 'out'))} · ↑ ${fmtBytes(pick(c, 'in'))}` + (src === 'all' ? ` · of it relay ↓ ${fmtBytes(trafficOf(c, 'out', 'relay'))} ↑ ${fmtBytes(trafficOf(c, 'in', 'relay'))}` : '') })).filter(r => r.value > 0).sort((a, b) => b.value - a.value)));
    rej.replaceChildren(data.rejections.length ? card('Rejected OpenVPN connection attempts · last 24 h', rejectionsTable(data.rejections, true)) : '');
  }
  async function load() {
    body.classList.add('loading');
    try {
      data = await api(`/api/overview?${rangeQuery()}`);
      sectionsBox.load();
      api(`/api/statistics?tz=${TZ}`).then(st => { heatEl.replaceChildren(heatmap(st.heat)); dailyEl.replaceChildren(dailyClients(st.daily)); },
        e => heatEl.replaceChildren(h('div', { class: 'empty' }, e.message)));
    } catch (e) { toast(e.message, 'err'); body.classList.remove('loading'); return; }
    state.live = data.live;
    exportBtn.disabled = !data.series.length;
    showPeriod(data);
    draw();
    renderLive(data.live);
    body.classList.remove('loading');
  }
  load();
  every(60000, load);
  return { onLive: live => { if (data) renderLive(live); } };
}
