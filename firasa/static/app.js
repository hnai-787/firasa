const token = document.querySelector('meta[name=firasa-token]').content;
// ---------- helpers (all data rendered via textContent; SSIDs are attacker-controlled) ----------
const $ = id => document.getElementById(id);
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'text') el.textContent = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'style') el.style.cssText = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return el;
}
const fmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
const fmtS = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'medium' });
const when = (v, secs) =>
  v == null
    ? '—'
    : h(
        'time',
        { datetime: new Date(v * 1000).toISOString(), title: new Date(v * 1000).toISOString() },
        (secs ? fmtS : fmt).format(new Date(v * 1000)),
      );
const tfmt = new Intl.DateTimeFormat(undefined, { timeStyle: 'medium' });
const span = (a, b) => {
  const A = new Date(a * 1000),
    B = new Date(b * 1000);
  return h(
    'time',
    { datetime: A.toISOString(), title: A.toISOString() + ' to ' + B.toISOString() },
    A.toDateString() === B.toDateString() ? `${fmtS.format(A)} to ${tfmt.format(B)}` : `${fmtS.format(A)} to ${fmtS.format(B)}`,
  );
};
const short = s => (s && s.length > 16 ? s.slice(0, 12) + '…' : s);
const nice = s =>
  String(s ?? '')
    .replaceAll('_', ' ')
    .replaceAll('-', ' ');
function toast(msg, err = false) {
  const t = h(
    'div',
    { class: 'toast' + (err ? ' err' : ''), role: err ? 'alert' : 'status' },
    h('span', {}, msg),
    h('button', { 'aria-label': 'Dismiss', onclick: () => t.remove() }, '×'),
  );
  $('toasts').append(t);
  setTimeout(() => t.remove(), err ? 9000 : 4500);
}
async function api(path, opt = {}) {
  const r = await fetch(path, { ...opt, headers: { ...(opt.headers || {}), 'X-FiRasa-Token': token } });
  if (!r.ok) {
    let x;
    try {
      x = await r.json();
    } catch {}
    const d = typeof x?.detail === 'string' ? x.detail : Array.isArray(x?.detail) ? 'Invalid input' : `Request failed (${r.status})`;
    throw Error(r.status === 403 ? 'The local session token was rejected. Reload the page.' : d);
  }
  return r.json();
}
const post = (path, v) => api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(v) });
async function busy(btn, fn) {
  btn.disabled = true;
  btn.classList.add('busy');
  try {
    return await fn();
  } finally {
    btn.disabled = false;
    btn.classList.remove('busy');
  }
}
function copyBtn(value, label) {
  return h(
    'button',
    {
      class: 'copy',
      type: 'button',
      'aria-label': 'Copy ' + label,
      onclick: async e => {
        try {
          await navigator.clipboard.writeText(value);
          e.target.textContent = 'Copied';
          setTimeout(() => (e.target.textContent = 'Copy'), 1400);
        } catch {
          toast('Copy failed. Select the value manually.', true);
        }
      },
    },
    'Copy',
  );
}
const provLabel = {
  'live-scan': 'Live scan',
  recorded: 'Authorized recording',
  'authorized-export': 'Sensor export',
  synthetic: 'Synthetic',
};
const provTag = p => h('span', { class: 'tag' + (p === 'synthetic' ? ' synthetic' : '') }, provLabel[p] || p);
const tally = c =>
  h(
    'span',
    { class: 'tally', 'aria-label': `${c.suspicious} suspicious, ${c.inconclusive} inconclusive, ${c.consistent} consistent` },
    h('span', { class: 's' + (c.suspicious ? '' : ' zero'), title: 'Suspicious' }, c.suspicious),
    h('span', { class: 'i' + (c.inconclusive ? '' : ' zero'), title: 'Inconclusive' }, c.inconclusive),
    h('span', { class: 'c' + (c.consistent ? '' : ' zero'), title: 'Consistent' }, c.consistent),
  );
const table = (head, rows, onRow) =>
  h(
    'div',
    { class: 'tablewrap' },
    h(
      'table',
      {},
      h(
        'thead',
        {},
        h(
          'tr',
          {},
          head.map(x => h('th', { scope: 'col' }, x)),
        ),
      ),
      h(
        'tbody',
        {},
        rows.map((r, i) => {
          const tr = h(
            'tr',
            {},
            r.map(v => h('td', {}, v)),
          );
          if (onRow) {
            tr.className = 'clickable';
            tr.onclick = e => {
              if (!e.target.closest('a,button')) onRow(i);
            };
          }
          return tr;
        }),
      ),
    ),
  );

// ---------- state ----------
const S = { runs: [], summaries: new Map(), selected: null, inventory: null, candidates: [], filter: 'pending', view: null };

// ---------- routing ----------
function route() {
  const [v, arg] = (location.hash.slice(1) || '').split('/');
  const view = ['scan', 'twins', 'aps', 'evidence', 'findings', 'inventory', 'review'].includes(v) ? v : 'scan';
  if (view === 'findings' && arg) S.selected = Number(arg);
  show(view);
}
function show(view) {
  const changed = S.view !== view;
  S.view = view;
  for (const s of document.querySelectorAll('.view')) s.hidden = s.id !== 'view-' + view;
  for (const a of document.querySelectorAll('.rail nav a')) {
    if (a.dataset.view === view) {
      a.setAttribute('aria-current', 'page');
      a.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    } else a.removeAttribute('aria-current');
  }
  $('main').classList.toggle('dark', view === 'twins');
  const load = {
    scan: loadScan,
    twins: loadTwins,
    aps: loadAps,
    evidence: loadRuns,
    findings: loadFindings,
    inventory: loadInventory,
    review: loadCandidates,
  }[view];
  load().catch(e => toast(e.message, true));
  if (changed) $('main').focus({ preventScroll: true });
}
window.addEventListener('hashchange', route);
const go = (view, arg) => {
  const h = '#' + view + (arg != null ? '/' + encodeURIComponent(arg) : '');
  if (location.hash === h) route();
  else location.hash = h;
};

// ---------- runs ----------
async function summary(id) {
  if (!S.summaries.has(id)) {
    const r = await api('/api/runs/' + id);
    S.summaries.set(id, r);
  }
  return S.summaries.get(id);
}
async function fetchRuns() {
  S.runs = await api('/api/runs');
  await Promise.all(S.runs.slice(0, 40).map(r => summary(r.id).catch(() => null)));
}
async function loadRuns() {
  await fetchRuns();
  const box = $('runs');
  box.replaceChildren();
  if (!S.runs.length) {
    box.append(
      h(
        'div',
        { class: 'none' },
        h('h3', {}, 'No analyses yet'),
        h('p', {}, 'Import a capture above. Register your approved inventory first so there is something to compare against.'),
        h('a', { class: 'btn', href: '#inventory' }, 'Open approved inventory'),
      ),
    );
    return;
  }
  box.append(
    table(
      ['Run', 'Input', 'Source', 'Verdicts', 'Analyzed', ''],
      S.runs.map(r => {
        const s = S.summaries.get(r.id);
        return [
          h('span', { class: 'mono' }, '#' + r.id),
          r.name,
          provTag(r.provenance),
          s ? tally(s.output.counts) : '—',
          when(r.created),
          h('a', { href: '#findings/' + r.id }, 'Open'),
        ];
      }),
      i => go('findings', S.runs[i].id),
    ),
  );
}

// ---------- evidence import ----------
const fileIn = $('file'),
  drop = $('drop');
function syncImport() {
  const f = fileIn.files[0],
    p = document.querySelector('input[name=prov]:checked');
  drop.classList.toggle('has-file', !!f);
  $('dropTitle').textContent = f ? f.name : 'Drop a capture file here';
  $('dropSub').textContent = f
    ? `${(f.size / 1048576).toFixed(f.size < 1048576 ? 2 : 1)} MiB. Click to choose a different file.`
    : 'or click to choose a .pcap, .pcapng or normalized .json file';
  let msg = '';
  if (!f && !p) msg = 'Choose a file and its source to continue.';
  else if (!f) msg = 'Choose a file to continue.';
  else if (!p) msg = 'Choose where this evidence came from.';
  else if (f.size > 32 * 1048576) msg = 'This file is larger than 32 MiB. Split the capture and import each part.';
  $('uploadHint').textContent = msg;
  $('uploadHint').className = f && f.size > 32 * 1048576 ? 'field-err' : 'muted small';
  $('upload').disabled = !!msg;
}
fileIn.onchange = syncImport;
$('provenance').onchange = syncImport;
['dragenter', 'dragover'].forEach(t =>
  drop.addEventListener(t, e => {
    e.preventDefault();
    drop.classList.add('over');
  }),
);
['dragleave', 'drop'].forEach(t =>
  drop.addEventListener(t, e => {
    e.preventDefault();
    drop.classList.remove('over');
  }),
);
drop.addEventListener('drop', e => {
  if (e.dataTransfer.files.length) {
    fileIn.files = e.dataTransfer.files;
    syncImport();
  }
});
$('upload').onclick = () =>
  busy($('upload'), async () => {
    const f = fileIn.files[0],
      p = document.querySelector('input[name=prov]:checked').value;
    try {
      const x = await api('/api/import?name=' + encodeURIComponent(f.name) + '&provenance=' + encodeURIComponent(p), {
        method: 'POST',
        body: f,
      });
      S.summaries.delete(x.run_id);
      fileIn.value = '';
      syncImport();
      toast(`Analysis #${x.run_id} complete.`);
      refreshPending();
      go('findings', x.run_id);
    } catch (e) {
      toast('Import failed. ' + e.message, true);
    }
  });
$('refresh').onclick = () => busy($('refresh'), () => loadRuns().catch(e => toast(e.message, true)));

// ---------- findings ----------
const EXPLAIN = {
  PROFILE_MATCH: r => `Observed fields match approved configuration version ${r.expected}.`,
  PROFILE_DIFFERENCE: r => `${nice(r.field)} differs from the approved configuration.`,
  CONFLICTING_OBSERVATIONS: r => `Frames in this window disagree with each other on ${nice(r.field)}.`,
  UNREGISTERED_IDENTITY: () => 'This BSSID advertises a protected network but has no approved configuration.',
  MISSING_FIELDS: r => `The capture did not carry ${r.observed.map(nice).join(', ')}, so those fields could not be compared.`,
  LIMITED_OBSERVATIONS: r => `Too few usable frames: the policy needs at least ${r.expected}.`,
  REVIEW_REQUIRED: () => 'No rule produced a decision. Review the evidence manually.',
};
const ORDER = { suspicious: 0, inconclusive: 1, consistent: 2 };
function reasonItem(r) {
  const text = (EXPLAIN[r.code] || (() => nice(r.code)))(r);
  const li = h('li', {}, h('div', { class: 'r-line' }, h('span', {}, text), h('span', { class: 'r-code' }, r.code)));
  if (r.code === 'PROFILE_DIFFERENCE' || r.code === 'CONFLICTING_OBSERVATIONS') {
    li.append(
      h(
        'dl',
        { class: 'diff' },
        h('dt', {}, 'Approved'),
        h('dd', {}, r.expected == null ? 'not set' : String(r.expected)),
        h('dt', {}, 'Observed'),
        h(
          'dd',
          {},
          r.observed.map((v, i) => [
            i ? ', ' : '',
            h('span', { class: String(v) === String(r.expected) ? 'match' : 'mismatch' }, String(v)),
          ]),
        ),
      ),
    );
  }
  if (r.evidence?.length) {
    li.append(
      h(
        'details',
        {},
        h(
          'summary',
          {},
          `${r.evidence_count} supporting frame${r.evidence_count === 1 ? '' : 's'}${r.evidence_count > r.evidence.length ? ` (first ${r.evidence.length} shown)` : ''}`,
        ),
        table(
          ['Frame', 'Sensor', 'Time'],
          r.evidence.map(e => [h('span', { class: 'mono' }, e.packet), e.sensor, when(e.timestamp, true)]),
        ),
      ),
    );
  }
  return li;
}
function eventCard(e, synthetic) {
  const facets = [
    ['Authorization', nice(e.authorization)],
    ['Consistency', e.consistency],
    ['Observability', nice(e.observability)],
    ['Coverage', e.coverage],
    ['Frames', e.observations],
    ['Approved version', e.profile_id ?? 'none'],
  ];
  return h(
    'article',
    { class: 'event ' + e.verdict },
    h(
      'div',
      { class: 'ev-head' },
      h('span', { class: 'verdict' }, e.verdict),
      h('span', { class: 'ident' }, e.ssid || '(hidden SSID)', h('span', { class: 'mono' }, e.bssid)),
      h('span', { class: 'when' }, span(e.window_start, e.window_end)),
    ),
    h(
      'dl',
      { class: 'facets' },
      facets.map(([k, v]) => h('div', {}, h('dt', {}, k), h('dd', {}, String(v)))),
    ),
    h('ul', { class: 'reasons' }, e.reasons.map(reasonItem)),
    h(
      'div',
      { class: 'ev-foot' },
      h('span', {}, e.note),
      e.candidate ? h('span', { class: 'flag' }, synthetic ? 'Change candidate (synthetic, not queued)' : 'Sent to change review') : null,
    ),
  );
}
async function loadFindings() {
  if (!S.runs.length || S.view === 'findings') await fetchRuns();
  const list = $('runlist');
  list.replaceChildren();
  if (!S.runs.length) {
    $('result').replaceChildren(
      h(
        'div',
        { class: 'none' },
        h('h3', {}, 'Nothing to show yet'),
        h('p', {}, 'Findings appear here after you import a capture.'),
        h('a', { class: 'btn', href: '#evidence' }, 'Import evidence'),
      ),
    );
    return;
  }
  if (!S.runs.some(r => r.id === S.selected)) S.selected = S.runs[0].id;
  for (const r of S.runs) {
    const s = S.summaries.get(r.id);
    list.append(
      h(
        'li',
        {},
        h(
          'button',
          { 'data-id': r.id, 'aria-current': r.id === S.selected ? 'true' : 'false', onclick: () => go('findings', r.id) },
          h('div', { class: 'rname' }, r.name),
          h(
            'div',
            { class: 'rmeta' },
            h('span', {}, '#' + r.id + (r.provenance === 'synthetic' ? ', synthetic' : '')),
            s ? tally(s.output.counts) : null,
          ),
        ),
      ),
    );
  }
  await showRun(S.selected);
}
async function showRun(id) {
  const r = await summary(id),
    o = r.output,
    c = o.counts,
    total = c.suspicious + c.inconclusive + c.consistent,
    box = $('result');
  const synthetic = r.provenance === 'synthetic';
  const head = h(
    'div',
    { class: 'run-head' },
    h(
      'div',
      {},
      h('h2', { style: 'font-size:28px' }, r.name),
      h(
        'div',
        { class: 'meta' },
        provTag(r.provenance),
        h('span', {}, 'Run #' + r.id),
        h('span', {}, 'Analyzed ', when(r.created)),
        h(
          'span',
          {},
          'Capture ',
          h('span', { class: 'mono', title: o.capture_sha256 }, short(o.capture_sha256)),
          copyBtn(o.capture_sha256, 'capture hash'),
        ),
      ),
    ),
    h(
      'div',
      { class: 'actions' },
      h(
        'button',
        {
          id: 'replayBtn',
          onclick: e =>
            busy(e.currentTarget, async () => {
              try {
                const x = await api(`/api/runs/${id}/replay`);
                x.match
                  ? toast('Replay matches. Re-running the stored evidence against the stored inventory gives the same decision.')
                  : toast('Replay mismatch. The stored decision could not be reproduced.', true);
              } catch (err) {
                toast(err.message, true);
              }
            }),
        },
        'Verify replay',
      ),
      h('a', { class: 'btn', href: `/api/runs/${id}/export/json`, download: '' }, 'Download JSON'),
      h('a', { class: 'btn', href: `/api/runs/${id}/export/csv`, download: '' }, 'Download CSV'),
    ),
  );
  const pct = n => (total ? (n / total) * 100 + '%' : '0');
  const sum = h(
    'div',
    { class: 'sheet summary' },
    h(
      'div',
      {
        class: 'vbar',
        role: 'img',
        'aria-label': `${c.suspicious} suspicious, ${c.inconclusive} inconclusive, ${c.consistent} consistent`,
      },
      h('i', { class: 's', style: `width:${pct(c.suspicious)}` }),
      h('i', { class: 'i', style: `width:${pct(c.inconclusive)}` }),
      h('i', { class: 'c', style: `width:${pct(c.consistent)}` }),
    ),
    h(
      'div',
      { class: 'row' },
      h(
        'div',
        { class: 'legend' },
        h('span', { class: 's' }, h('b', {}, c.suspicious), 'suspicious'),
        h('span', { class: 'i' }, h('b', {}, c.inconclusive), 'inconclusive'),
        h('span', { class: 'c' }, h('b', {}, c.consistent), 'consistent'),
      ),
      h(
        'dl',
        { class: 'stats' },
        [
          ['Frames', o.stats.packets],
          ['AP observations', o.stats.observations],
          ['Parse errors', o.stats.errors],
          ['Outside inventory', o.outside_scope_observations],
          ['Coverage', o.stats.coverage],
          ['Engine', o.engine_version],
        ].map(([k, v]) => h('div', {}, h('dt', {}, k), h('dd', {}, String(v ?? '—')))),
      ),
    ),
  );
  const events = [...o.events].sort((a, b) => ORDER[a.verdict] - ORDER[b.verdict]);
  const ev = events.length
    ? events.map(e => eventCard(e, synthetic))
    : [
        h(
          'div',
          { class: 'none', style: 'margin-top:14px' },
          h('h3', {}, 'No protected networks seen'),
          h(
            'p',
            {},
            'Nothing in this capture advertised an SSID in the approved inventory. That is not evidence that those networks were absent.',
          ),
        ),
      ];
  const warnings = o.stats.warnings?.length
    ? h(
        'div',
        { class: 'sheet' },
        h('h3', {}, 'Parser warnings'),
        h(
          'ul',
          {},
          o.stats.warnings.map(w => h('li', {}, String(w))),
        ),
      )
    : null;
  const aps = h(
    'details',
    { class: 'sheet' },
    h('summary', {}, `All observed AP advertisements (${o.observed_aps.length})`),
    h(
      'p',
      { class: 'muted small', style: 'margin:4px 0 10px' },
      'Includes networks outside the protected inventory. Being seen is not the same as being approved.',
    ),
  );
  // Built on first open and capped, so very large captures do not stall the page.
  aps.addEventListener('toggle', () => {
    if (!aps.open || aps.dataset.built) return;
    aps.dataset.built = '1';
    const LIMIT = 250,
      slot = h('div', {}),
      note = h('p', { class: 'hint', style: 'margin-top:8px' });
    const q = h('input', {
      type: 'text',
      placeholder: 'Filter by SSID or BSSID',
      'aria-label': 'Filter observed APs',
      autocomplete: 'off',
      spellcheck: 'false',
      style: 'max-width:320px;margin-bottom:10px',
    });
    const draw = () => {
      const t = q.value.trim().toLowerCase(),
        rows = t
          ? o.observed_aps.filter(a => (a.ssid || '').toLowerCase().includes(t) || a.bssid.toLowerCase().includes(t))
          : o.observed_aps;
      slot.replaceChildren(
        table(
          ['SSID', 'Claimed BSSID', 'Channels', 'Advertised security', 'Frames', 'First seen', 'Last seen'],
          rows
            .slice(0, LIMIT)
            .map(a => [
              a.ssid || '(hidden)',
              h('span', { class: 'mono' }, a.bssid),
              a.channels.join(', '),
              h('span', { class: 'mono' }, a.security.join(', ')),
              a.count,
              when(a.first_seen, true),
              when(a.last_seen, true),
            ]),
        ),
      );
      note.textContent =
        rows.length > LIMIT
          ? `Showing ${LIMIT} of ${rows.length}. Filter to narrow the list, or download the JSON export for all of them.`
          : `${rows.length} shown.`;
    };
    let timer;
    q.oninput = () => {
      clearTimeout(timer);
      timer = setTimeout(draw, 150);
    };
    aps.append(q, slot, note);
    draw();
  });
  const tech = h(
    'details',
    { class: 'sheet' },
    h('summary', {}, 'Policy, snapshot and capture statistics'),
    h('pre', {}, JSON.stringify({ policy: o.policy, snapshot_hash: o.snapshot_hash, output_hash: r.output_hash, stats: o.stats }, null, 2)),
  );
  box.replaceChildren(
    ...[
      head,
      synthetic
        ? h(
            'div',
            { class: 'synthetic-band', role: 'note' },
            h('strong', {}, 'Synthetic fixture.'),
            h('span', {}, 'These verdicts come from test data. They are not wireless measurements and must not be reported as such.'),
          )
        : null,
      sum,
      h('h2', { style: 'margin-top:26px' }, `Protected network events (${events.length})`),
      ...ev,
      warnings,
      aps,
      tech,
    ].filter(Boolean),
  );
  for (const b of document.querySelectorAll('#runlist button')) b.setAttribute('aria-current', String(Number(b.dataset.id) === id));
}

// ---------- inventory ----------
const SECPRESETS = [
  ['RSN:000fac04:000fac04:000fac02', 'WPA2-Personal (AES)'],
  ['RSN:000fac04:000fac04:000fac02,000fac08', 'WPA2/WPA3-Personal (transition)'],
  ['RSN:000fac04:000fac04:000fac08', 'WPA3-Personal'],
  ['RSN:000fac02:000fac02,000fac04:000fac02', 'WPA2-Personal, TKIP allowed'],
  ['RSN:000fac04:000fac04:000fac01', 'WPA2-Enterprise'],
  ['RSN:000fac04:000fac04:000fac12', 'Enhanced Open (OWE)'],
  ['open', 'Open, no password'],
];
const COMMON = [
  { k: 'operator', label: 'Recorded by', type: 'text', hint: 'Your name or role.' },
  {
    k: 'source',
    label: 'Independent source',
    type: 'text',
    hint: 'Change ticket, asset register entry or controller export ID.',
    wide: true,
  },
  { k: 'effective_at', label: 'Effective from', type: 'time' },
];
const GROUP = [
  { k: 'ssid', label: 'Protected SSID', type: 'text', req: true },
  ...COMMON,
  {
    k: 'complete',
    label: 'Inventory completeness',
    type: 'check',
    text: 'Every approved AP for this SSID is registered, confirmed from independent records.',
  },
];
const PROFILE = [
  { k: 'ssid', label: 'SSID', type: 'text', list: 'ssidList', hint: 'Must match a protected network.' },
  { k: 'bssid', label: 'BSSID', type: 'text', placeholder: '02:00:00:00:00:01', mono: true },
  {
    k: 'security',
    label: 'Security policy',
    type: 'secpick',
    mono: true,
    hint: 'Pick what your router is set to. Choose Other to paste the exact policy shown on the Fingerprints page.',
    wide: true,
  },
  {
    k: 'pmf',
    label: 'Management frame protection',
    type: 'select',
    opts: [
      ['', 'Not specified'],
      ['disabled', 'Disabled'],
      ['capable', 'Capable'],
      ['required', 'Required'],
    ],
  },
  { k: 'protocol', label: 'Protocols (optional)', type: 'text', placeholder: 'HT,VHT,HE' },
  { k: 'channel', label: 'Channel (optional)', type: 'number', min: 1, max: 233 },
  { k: 'beacon_interval', label: 'Beacon interval, TU (optional)', type: 'number', min: 1, max: 65535 },
  ...COMMON,
];
const localNow = (t = Date.now()) => {
  const d = new Date(t);
  d.setMinutes(d.getMinutes() - d.getTimezoneOffset());
  return d.toISOString().slice(0, 16);
};
function buildFields(box, prefix, spec, init = {}) {
  box.replaceChildren();
  for (const f of spec) {
    const id = prefix + f.k;
    let input;
    if (f.type === 'select') {
      input = h(
        'select',
        { id },
        f.opts.map(([v, n]) => h('option', { value: v }, n)),
      );
      input.value = init[f.k] ?? '';
    } else if (f.type === 'secpick') {
      const v = init[f.k] ?? '',
        known = SECPRESETS.some(([p]) => p === v);
      const text = h('input', {
        id,
        type: 'text',
        class: 'mono',
        autocomplete: 'off',
        spellcheck: 'false',
        'aria-label': 'Exact security policy',
        placeholder: 'RSN:…',
        hidden: !v || known,
      });
      text.value = v;
      const pick = h(
        'select',
        {
          id: id + '-pick',
          'aria-describedby': f.hint ? id + '-hint' : null,
          onchange: e => {
            const o = e.target.value;
            text.hidden = o !== 'other';
            if (o !== 'other') text.value = o;
            else {
              text.value = '';
              text.focus();
            }
          },
        },
        h('option', { value: '' }, 'Choose…'),
        SECPRESETS.map(([p, n]) => h('option', { value: p }, n)),
        h('option', { value: 'other' }, 'Other (paste exact policy)'),
      );
      pick.value = !v ? '' : known ? v : 'other';
      box.append(
        h(
          'div',
          { class: f.wide ? 'wide' : null },
          h('label', { for: id + '-pick' }, f.label),
          pick,
          text,
          f.hint ? h('div', { class: 'hint', id: id + '-hint' }, f.hint) : null,
        ),
      );
      continue;
    } else if (f.type === 'check') {
      box.append(
        h(
          'div',
          { class: 'wide' },
          h('span', { class: 'label' }, f.label),
          h('label', { class: 'check' }, h('input', { type: 'checkbox', id, checked: !!init[f.k] }), f.text),
        ),
      );
      continue;
    } else {
      input = h('input', {
        id,
        type: f.type === 'time' ? 'datetime-local' : f.type,
        list: f.list,
        placeholder: f.placeholder,
        min: f.min,
        max: f.max,
        autocomplete: 'off',
        spellcheck: 'false',
        class: f.mono ? 'mono' : null,
      });
      input.value = f.type === 'time' ? localNow(init[f.k] != null ? init[f.k] * 1000 : undefined) : (init[f.k] ?? '');
    }
    if (f.hint) input.setAttribute('aria-describedby', id + '-hint');
    box.append(
      h(
        'div',
        { class: f.wide ? 'wide' : null },
        h('label', { for: id }, f.label),
        input,
        f.hint ? h('div', { class: 'hint', id: id + '-hint' }, f.hint) : null,
      ),
    );
  }
}
function readFields(prefix, spec) {
  const o = {};
  for (const f of spec) {
    const el = $(prefix + f.k),
      v = el.type === 'checkbox' ? el.checked : el.value.trim();
    o[f.k] =
      f.type === 'time'
        ? v
          ? Date.parse(v) / 1000
          : null
        : f.type === 'check'
          ? v
          : f.type === 'number'
            ? v === ''
              ? null
              : Number(v)
            : v || null;
  }
  return o;
}
function validate(prefix, spec, o) {
  let first = null;
  for (const f of spec) {
    const el = $(prefix + f.k);
    if (!el || el.type === 'checkbox') continue;
    el.removeAttribute('aria-invalid');
    $(prefix + f.k + '-pick')?.removeAttribute('aria-invalid');
    el.parentElement.querySelector('.field-err')?.remove();
    let err = null;
    const v = o[f.k];
    const required = f.req || ['ssid', 'operator', 'source', 'effective_at', 'bssid', 'security'].includes(f.k);
    if (required && (v == null || v === '' || Number.isNaN(v))) err = 'Required.';
    else if (f.k === 'bssid' && v && !/^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$/i.test(v)) err = 'Use six hex pairs, e.g. 02:00:00:00:00:01.';
    else if (f.type === 'number' && v != null && (!Number.isInteger(v) || v < f.min || v > f.max))
      err = `Whole number from ${f.min} to ${f.max}.`;
    if (err) {
      const tgt = el.hidden ? $(prefix + f.k + '-pick') || el : el;
      tgt.setAttribute('aria-invalid', 'true');
      el.parentElement.append(h('div', { class: 'field-err' }, err));
      first ??= tgt;
    }
  }
  if (first) {
    first.focus();
    return false;
  }
  return true;
}
buildFields($('profileFields'), 'p_', PROFILE);
buildFields($('groupFields'), 'g_', GROUP);
function seg(showProfile) {
  $('segProfile').setAttribute('aria-selected', showProfile);
  $('segGroup').setAttribute('aria-selected', !showProfile);
  $('profileForm').hidden = !showProfile;
  $('groupForm').hidden = showProfile;
  $('formTitle').textContent = showProfile ? 'Record an approved AP configuration' : 'Record a protected network';
}
$('segProfile').onclick = () => seg(true);
$('segGroup').onclick = () => seg(false);
$('profileForm').onsubmit = e => {
  e.preventDefault();
  const o = readFields('p_', PROFILE);
  if (!validate('p_', PROFILE, o)) return;
  busy(e.submitter || e.target.querySelector('button'), async () => {
    try {
      const x = await post('/api/profiles', o);
      toast(`Configuration version ${x.profile_version} recorded.`);
      buildFields($('profileFields'), 'p_', PROFILE, { ssid: o.ssid, operator: o.operator });
      await loadInventory();
    } catch (err) {
      toast(err.message, true);
    }
  });
};
$('groupForm').onsubmit = e => {
  e.preventDefault();
  const o = readFields('g_', GROUP);
  if (!validate('g_', GROUP, o)) return;
  busy(e.submitter || e.target.querySelector('button'), async () => {
    try {
      const x = await post('/api/groups', o);
      toast(`Network version ${x.group_version} recorded.`);
      buildFields($('groupFields'), 'g_', GROUP, { operator: o.operator });
      await loadInventory();
    } catch (err) {
      toast(err.message, true);
    }
  });
};
const PF = ['security', 'pmf', 'protocol', 'channel', 'beacon_interval'];
async function loadInventory() {
  const x = (S.inventory = await api('/api/inventory'));
  const box = $('register');
  box.replaceChildren();
  document.querySelectorAll('datalist').forEach(d => d.remove());
  document.body.append(
    h(
      'datalist',
      { id: 'ssidList' },
      [...new Set(x.groups.map(g => g.ssid))].map(s => h('option', { value: s })),
    ),
    h(
      'datalist',
      { id: 'secList' },
      [...new Set(x.profiles.map(p => p.security))].map(s => h('option', { value: s })),
    ),
  );
  const ssids = [...new Set([...x.groups.map(g => g.ssid), ...x.profiles.map(p => p.ssid)])].sort();
  if (!ssids.length) {
    box.append(
      h(
        'div',
        { class: 'none' },
        h('h3', {}, 'The inventory is empty'),
        h('p', {}, 'Start by recording a protected network, then add each approved AP configuration for it.'),
        h(
          'button',
          {
            type: 'button',
            onclick: () => {
              seg(false);
              $('g_ssid').focus();
            },
          },
          'Record a protected network',
        ),
      ),
    );
    return;
  }
  for (const s of ssids) {
    const groups = x.groups.filter(g => g.ssid === s).sort((a, b) => b.effective - a.effective || b.id - a.id),
      cur = groups[0];
    const blk = h(
      'section',
      { class: 'ssid-block' },
      h(
        'header',
        {},
        h('h3', {}, s),
        cur
          ? h(
              'span',
              { class: 'tag' + (cur.complete ? ' approved' : ' pending') },
              cur.complete ? 'Inventory complete' : 'Inventory not confirmed complete',
            )
          : h('span', { class: 'tag suspicious' }, 'No protected network record'),
        h('span', { class: 'muted small' }, `${groups.length} network version${groups.length === 1 ? '' : 's'}`),
      ),
    );
    if (groups.length)
      blk.append(
        h(
          'details',
          {},
          h('summary', {}, 'Network versions'),
          h(
            'ol',
            { class: 'timeline' },
            groups.map(g =>
              h(
                'li',
                {},
                h('div', { class: 't' }, h('b', {}, 'Version ' + g.id), 'Effective ', when(g.effective)),
                h(
                  'div',
                  { class: 'kv' },
                  h('div', {}, h('span', {}, 'Complete '), h('code', {}, g.complete ? 'yes' : 'no')),
                  h('div', {}, h('span', {}, 'By '), h('b', {}, g.operator)),
                  h('div', {}, h('span', {}, 'Source '), h('b', {}, g.source)),
                ),
              ),
            ),
          ),
        ),
      );
    const byB = new Map();
    for (const p of x.profiles.filter(p => p.ssid === s)) {
      if (!byB.has(p.bssid)) byB.set(p.bssid, []);
      byB.get(p.bssid).push(p);
    }
    for (const [b, vs] of [...byB].sort()) {
      vs.sort((a, b) => a.effective_at - b.effective_at || a.id - b.id);
      blk.append(
        h('div', { class: 'bssid-h' }, b),
        h(
          'ol',
          { class: 'timeline' },
          [...vs].reverse().map(p => {
            const prev = vs[vs.indexOf(p) - 1];
            return h(
              'li',
              {},
              h('div', { class: 't' }, h('b', {}, 'Version ' + p.id), 'Effective ', when(p.effective_at)),
              h(
                'div',
                {},
                h(
                  'div',
                  { class: 'kv' },
                  PF.map(k =>
                    h(
                      'div',
                      { class: prev && prev[k] !== p[k] ? 'changed' : null },
                      h('span', {}, nice(k) + ' '),
                      h('code', {}, p[k] ?? '—'),
                    ),
                  ),
                ),
                h(
                  'div',
                  { class: 'kv', style: 'margin-top:4px' },
                  h('div', {}, h('span', {}, 'By '), h('b', {}, p.operator)),
                  h('div', {}, h('span', {}, 'Source '), h('b', {}, p.source)),
                ),
              ),
            );
          }),
        ),
      );
    }
    box.append(blk);
  }
}

// ---------- review ----------
async function refreshPending() {
  try {
    S.candidates = await api('/api/candidates');
    const n = S.candidates.filter(c => c.status === 'pending').length;
    $('pendingCount').hidden = !n;
    $('pendingCount').textContent = n;
    $('pendingCount').setAttribute('aria-label', n + ' pending');
  } catch {}
}
for (const b of document.querySelectorAll('[data-filter]'))
  b.onclick = () => {
    S.filter = b.dataset.filter;
    document.querySelectorAll('[data-filter]').forEach(x => x.setAttribute('aria-selected', x === b));
    renderCandidates();
  };
async function loadCandidates() {
  await Promise.all([refreshPending(), S.inventory ? null : api('/api/inventory').then(x => (S.inventory = x))]);
  renderCandidates();
}
function renderCandidates() {
  const box = $('candidates');
  box.replaceChildren();
  const list = S.candidates.filter(c => S.filter === 'all' || c.status === 'pending');
  if (!list.length) {
    box.append(
      h(
        'div',
        { class: 'none' },
        h('h3', {}, S.filter === 'pending' ? 'Nothing waiting for review' : 'No change candidates yet'),
        h(
          'p',
          {},
          'Candidates appear when an approved AP is seen with a different configuration in authorized evidence. Synthetic fixtures never enter this queue.',
        ),
      ),
    );
    return;
  }
  for (const c of list) box.append(candidateCard(c));
}
function candidateCard(c) {
  const e = c.data,
    old = S.inventory?.profiles.find(p => p.id === c.profile_id);
  const diffs = e.reasons.filter(r => r.code === 'PROFILE_DIFFERENCE' || r.code === 'CONFLICTING_OBSERVATIONS');
  const card = h(
    'article',
    { class: 'cand' },
    h(
      'div',
      { class: 'cand-head' },
      h('h2', {}, e.ssid),
      h('span', { class: 'mono muted' }, e.bssid),
      h('span', { class: 'tag ' + c.status }, c.status),
      h(
        'span',
        { class: 'cand-meta' },
        'Candidate #' + c.id + ', from ',
        h('a', { href: '#findings/' + c.run_id }, 'run #' + c.run_id),
        ', seen ',
        when(e.window_start),
      ),
    ),
    h('p', { class: 'small muted' }, `Approved configuration version ${c.profile_id} was in effect. The capture showed:`),
    h('ul', { class: 'reasons' }, diffs.map(reasonItem)),
  );
  if (c.status !== 'pending') {
    card.append(
      h(
        'p',
        { class: 'small', style: 'margin-top:12px' },
        c.status === 'approved' ? `Approved as configuration version ${c.approved_profile_id} by ` : 'Rejected by ',
        h('b', {}, c.reviewer || '—'),
        '. Record: ',
        c.review_source || '—',
      ),
    );
    return card;
  }
  const id = 'c' + c.id + '_';
  const form = h('form', { novalidate: true });
  const dec = v =>
    h(
      'label',
      { class: 'radio-card' },
      h('input', { type: 'radio', name: id + 'dec', value: v }),
      h(
        'div',
        {},
        h('b', {}, v === 'rejected' ? 'Not an approved change' : 'Approved change'),
        h(
          'span',
          {},
          v === 'rejected'
            ? 'Keep the current configuration. The AP stays suspicious until it matches again.'
            : 'Maintenance records confirm the change. Record a new configuration version.',
        ),
      ),
    );
  const edit = h(
    'div',
    { class: 'profile-edit', hidden: true },
    h('h3', {}, 'New configuration version'),
    h(
      'p',
      { class: 'hint', style: 'margin-bottom:12px' },
      'Prefilled from the current approved version, not from the capture. Change only what your maintenance record confirms.',
    ),
    h('div', { class: 'fields', id: id + 'pf' }),
  );
  const people = h(
    'div',
    { class: 'fields' },
    h('div', {}, h('label', { for: id + 'op' }, 'Reviewed by'), h('input', { type: 'text', id: id + 'op', autocomplete: 'off' })),
    h(
      'div',
      { class: 'wide' },
      h('label', { for: id + 'src' }, 'Maintenance record'),
      h('input', { type: 'text', id: id + 'src', autocomplete: 'off', 'aria-describedby': id + 'src-h' }),
      h('div', { class: 'hint', id: id + 'src-h' }, 'Ticket or change record that supports this decision.'),
    ),
  );
  const submit = h('button', { class: 'primary', type: 'submit', disabled: true }, 'Record decision');
  form.append(
    h('fieldset', { class: 'radio-cards decide' }, h('legend', { class: 'sr' }, 'Decision'), dec('rejected'), dec('approved')),
    people,
    edit,
    h('div', { class: 'form-foot' }, submit, h('span', { class: 'hint' }, 'Decisions are final and kept in the audit trail.')),
  );
  const spec = PROFILE.filter(f => !['operator', 'source', 'ssid', 'bssid'].includes(f.k));
  form.onchange = ev => {
    if (ev.target.name !== id + 'dec') return;
    const v = ev.target.value;
    edit.hidden = v !== 'approved';
    submit.disabled = false;
    submit.textContent = v === 'approved' ? 'Record approved version' : 'Record rejection';
    if (v === 'approved' && !edit.dataset.built) {
      buildFields($(id + 'pf'), id + 'p_', spec, old ? { ...old, effective_at: undefined } : {});
      edit.dataset.built = '1';
    }
  };
  form.onsubmit = ev => {
    ev.preventDefault();
    const v = form.querySelector(`input[name="${id}dec"]:checked`)?.value;
    if (!v) return;
    const base = { operator: $(id + 'op').value.trim() || null, source: $(id + 'src').value.trim() || null };
    if (
      !validate(
        id,
        [
          { k: 'op', req: true },
          { k: 'src', req: true },
        ],
        { op: base.operator, src: base.source },
      )
    )
      return;
    let body = { decision: v, ...base };
    if (v === 'approved') {
      const p = readFields(id + 'p_', spec);
      if (!validate(id + 'p_', spec, p)) return;
      if (old && !PF.some(k => (p[k] ?? null) !== (old[k] ?? null))) {
        toast('Nothing changed from the current approved version. Edit the field your maintenance record confirms.', true);
        return;
      }
      body.profile = { ...p, ssid: e.ssid, bssid: e.bssid };
    }
    busy(submit, async () => {
      try {
        const x = await post(`/api/candidates/${c.id}/review`, body);
        toast(v === 'approved' ? `Approved. Configuration version ${x.approved_profile_id} recorded.` : 'Rejection recorded.');
        S.inventory = null;
        await loadCandidates();
      } catch (err) {
        toast(err.message, true);
      }
    });
  };
  card.append(form);
  return card;
}

// ---------- live scan: shared helpers ----------
const SVG = 'http://www.w3.org/2000/svg';
function sv(tag, attrs, ...kids) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v);
  for (const k of kids.flat()) if (k) el.append(k);
  return el;
}
const sigLevel = r => (r == null ? 0 : r >= -55 ? 4 : r >= -67 ? 3 : r >= -75 ? 2 : 1);
const SIGWORD = ['Unknown', 'Weak', 'Fair', 'Good', 'Excellent'];
function bars(rssi) {
  const n = sigLevel(rssi),
    col = n >= 3 ? '#0d7169' : n === 2 ? '#4f6fb6' : '#875000';
  return sv(
    'svg',
    { viewBox: '0 0 22 18', 'aria-hidden': 'true' },
    [0, 1, 2, 3].map(i => sv('rect', { x: i * 6, y: 13 - i * 4, width: 4, height: 5 + i * 4, rx: 1, fill: i < n ? col : '#d3d9e6' })),
  );
}
function sigCell(rssi) {
  return h(
    'div',
    { class: 'sig' },
    bars(rssi),
    h('small', {}, rssi == null ? 'Signal unknown' : `${SIGWORD[sigLevel(rssi)]}`, h('br'), rssi == null ? '' : `${rssi} dBm`),
  );
}
const AKM = {
  '000fac01': 'Enterprise',
  '000fac02': 'WPA2-Personal',
  '000fac03': 'Enterprise (FT)',
  '000fac04': 'WPA2-Personal (FT)',
  '000fac05': 'Enterprise',
  '000fac06': 'WPA2-Personal',
  '000fac08': 'WPA3-Personal',
  '000fac09': 'WPA3-Personal (FT)',
  '000fac0c': 'WPA3-Enterprise',
  '000fac12': 'OWE (Enhanced Open)',
  '000fac18': 'WPA3-Personal',
};
function secInfo(fp) {
  const s = fp.security;
  if (s === 'open') return { text: 'Open, no password', open: true };
  if (s === 'WPA1') return { text: 'WPA (legacy)', open: false, weak: true };
  if (!s || s === 'legacy-or-unknown') return { text: fp.privacy ? 'Encrypted (type unknown)' : 'Unknown', open: false };
  const akms = (s.split(':')[3] || '')
      .split(',')
      .map(a => AKM[a])
      .filter(Boolean),
    u = [...new Set(akms)];
  let text = u.includes('WPA2-Personal') && u.includes('WPA3-Personal') ? 'WPA2/WPA3-Personal' : u[0] || 'Protected';
  const [, grp, pw = ''] = s.split(':');
  if (grp === '000fac02' || pw.includes('000fac02')) text += pw.includes('000fac04') ? ' · TKIP allowed' : ' · TKIP only';
  return { text, open: false, weak: /TKIP/.test(text) };
}
function lock(open) {
  return sv(
    'svg',
    { viewBox: '0 0 24 24', 'aria-hidden': 'true' },
    sv('rect', { x: 5, y: 11, width: 14, height: 10, rx: 2 }),
    sv('path', { d: open ? 'M8 11V7a4 4 0 0 1 7.5-2' : 'M8 11V7a4 4 0 0 1 8 0v4' }),
  );
}
function secCell(fp) {
  const i = secInfo(fp);
  return h(
    'div',
    { class: 'sec' + (i.open ? ' open' : '') },
    lock(i.open),
    h(
      'span',
      {},
      i.text,
      fp.pmf
        ? h('small', { class: 'muted', style: 'display:block;font-weight:400;font-size:12px' }, 'Mgmt-frame protection: ' + fp.pmf)
        : null,
    ),
  );
}
function gen(fp, bands) {
  const p = fp.protocol || '';
  const six = (bands || []).includes('6 GHz');
  return p.includes('EHT')
    ? 'Wi-Fi 7'
    : p.includes('HE')
      ? six
        ? 'Wi-Fi 6E'
        : 'Wi-Fi 6'
      : p.includes('VHT')
        ? 'Wi-Fi 5'
        : p.includes('HT')
          ? 'Wi-Fi 4'
          : p
            ? p
            : 'Legacy (a/b/g)';
}
const LEVEL = {
  strong: { mark: '!', word: 'Suspicious', cls: 'strong' },
  some: { mark: '?', word: 'Inconclusive', cls: 'some' },
  none: { mark: '✓', word: 'No signs found', cls: 'ok' },
};
const mark = l => h('span', { class: 'mark ' + LEVEL[l].cls, 'aria-hidden': 'true' }, LEVEL[l].mark);
const INVBADGE = {
  approved: ['ok', '✓ Approved'],
  'not approved': ['strong', 'Not in inventory'],
  'no inventory': ['plain', 'No inventory'],
  'hidden name': ['plain', 'Hidden name'],
};
const invBadge = a => {
  const [c, t] = INVBADGE[a.inventory] || ['plain', a.inventory];
  return h('span', { class: 'badge ' + c }, t);
};
const ago = t => {
  const s = Math.round(Date.now() / 1000 - t);
  return s < 90
    ? 'just now'
    : s < 5400
      ? Math.round(s / 60) + ' min ago'
      : s < 172800
        ? Math.round(s / 3600) + ' h ago'
        : Math.round(s / 86400) + ' days ago';
};
const est = sweeps => Math.round(sweeps * 4.5);
const debounce = (fn, ms = 150) => {
  let t;
  return (...a) => {
    clearTimeout(t);
    t = setTimeout(() => fn(...a), ms);
  };
};
// Re-rendering replaces nodes; put keyboard focus back on the control with the same key.
function keepFocus(render) {
  const k = document.activeElement?.dataset?.key;
  render();
  if (k) {
    const el = document.querySelector(`[data-key="${CSS.escape(k)}"]`);
    if (el) el.focus({ preventScroll: true });
  }
}
// What each sign means for the person scanning, and what to do about it.
const GUIDE = {
  UNAPPROVED:
    'Look up this address on your router or controller admin page. If it is yours, add it to the inventory. If not, do not connect to this name until it is gone.',
  APPROVED_MISMATCH:
    'An approved address now advertises different settings. Ask whoever manages the network whether it was reconfigured. If nobody changed it, something is copying it.',
  FINGERPRINT_CHANGED:
    'Ask whether the router was updated or its settings changed. If nobody changed it, do not connect until it is checked.',
  SECURITY_MISMATCH:
    'Do not connect to the copy with weaker or different security. Forget the network on your devices and rejoin only near the access point you trust.',
  PMF_MISMATCH:
    'Copies often switch off management-frame protection. Check the router setting; if it does not match, avoid the access point that differs.',
  HARDWARE_MISMATCH: 'This can be a second router or mesh node of another model. If you do not own one, treat it as a copy.',
  NEW_ADDRESS:
    'A new access point appeared under a name you have seen before. If you added a router or extender, mark it as known. Otherwise keep away from it.',
  CLONED_ADDRESS: 'Two radios are using one address at the same time, which is how copies hide. Avoid this network and tell its owner.',
  CLOCK_MISMATCH: 'Two transmitters seem to share this address. If the router did not just restart, avoid the network and tell its owner.',
  LOOKALIKE_NAME: 'Check the exact spelling before you connect. This name imitates another network nearby.',
  MIXED_ALPHABETS: 'Letters from different alphabets look identical on screen. Type the name yourself rather than picking it from a list.',
};
const chip = b => h('span', { class: 'apchip mono', title: 'Access point ' + b }, b);
function signList(signs, dark) {
  return h(
    'ul',
    { class: 'signs' },
    signs.map(s => h('li', {}, mark(s.level), h('span', {}, s.text, ' ', h('span', { class: 'chips' }, s.bssids.map(chip))))),
  );
}

// ---------- Scan page ----------
S.scan = null;
S.status = null;
S.adapterSel = null;
S.scanning = false;
async function loadScan() {
  const [st, res] = await Promise.all([api('/api/scan/status'), api('/api/scans/latest')]);
  S.status = st;
  S.scan = res;
  renderAdapters();
  renderScan();
  twinBadge();
  loadAuto();
  renderFirstRun();
}
function renderAdapters() {
  const st = S.status,
    box = $('adapters');
  box.replaceChildren(h('legend', {}, 'Scan with'));
  $('scanUnavailable').hidden = st.available;
  if (!st.available) $('scanUnavailable').replaceChildren(h('b', {}, 'Scanning is not available here. '), st.reason || '');
  $('scanBtn').disabled = !st.available || S.scanning;
  $('auto').disabled = !st.available;
  if (!st.adapters.length) {
    box.append(h('span', { class: 'muted small' }, st.available ? 'No adapters reported.' : 'No Wi-Fi adapter available.'));
    return;
  }
  if (!S.adapterSel) {
    const idle = st.adapters.filter(a => a.state !== 'connected');
    S.adapterSel = new Set((idle.length ? idle : st.adapters).map(a => a.id));
  }
  for (const a of st.adapters) {
    const cb = h('input', {
      type: 'checkbox',
      checked: S.adapterSel.has(a.id),
      onchange: e => {
        e.target.checked ? S.adapterSel.add(a.id) : S.adapterSel.delete(a.id);
      },
    });
    box.append(
      h(
        'label',
        { class: 'chip' },
        cb,
        h('span', {}, a.label),
        h('span', { class: 'st' }, a.state === 'connected' ? '· in use' : '· idle'),
      ),
    );
  }
}
async function doScan(btn) {
  if (S.scanning || !S.status?.available) return;
  const adapters = [...(S.adapterSel || [])];
  if (S.status.adapters.length && !adapters.length) {
    toast('Choose at least one adapter to scan with.', true);
    return;
  }
  const sweeps = Number($('sweeps').value);
  S.scanning = true;
  $('scanBtn').disabled = true;
  $('scanProgress').hidden = false;
  $('scanBtnText').textContent = `Scanning… about ${est(sweeps)} s`;
  try {
    S.scan = await post('/api/scan', { sweeps, adapters: S.status.adapters.length ? adapters : null });
    const c = S.scan.counts;
    toast(
      `Scan complete: ${c.aps} access points in ${c.networks} networks.` +
        (c.strong ? ` ${c.strong} suspicious.` : '') +
        (c.some ? ` ${c.some} inconclusive.` : '') +
        (!c.strong && !c.some ? ' No signs found.' : ''),
    );
    renderScan();
    twinBadge();
    renderFirstRun();
    if (S.view === 'twins') renderTwins();
  } catch (e) {
    toast(e.message, true);
  } finally {
    S.scanning = false;
    $('scanBtn').disabled = !S.status.available;
    $('scanProgress').hidden = true;
    $('scanBtnText').textContent = 'Scan now';
  }
}
$('scanBtn').onclick = () => doScan();
$('twinScan').onclick = () => doScan();
$('sweeps').onchange = () => {
  if (!S.scan?.scan) renderScan();
};
// ---------- background scanning (runs in the FiRasa server, not in this page) ----------
S.auto = null;
async function loadAuto() {
  try {
    S.auto = await api('/api/autoscan');
  } catch {
    return;
  }
  renderAuto();
}
function renderAuto() {
  const a = S.auto;
  if (!a) return;
  $('auto').checked = a.enabled;
  const sel = $('autoEvery');
  if (![...sel.options].some(o => o.value === String(a.interval_minutes)))
    sel.append(h('option', { value: a.interval_minutes }, a.interval_minutes + ' min'));
  sel.value = String(a.interval_minutes);
  const mins = a.next_run ? Math.max(0, Math.round((a.next_run - Date.now() / 1000) / 60)) : null;
  $('autoStatus').textContent = !a.enabled
    ? 'Off. Background scans keep running while FiRasa is open, even with this page closed.'
    : a.last_error
      ? 'On. Last background scan: ' + a.last_error
      : mins == null
        ? 'On. First scan starting…'
        : `On. Next scan ${mins < 1 ? 'in under a minute' : `in about ${mins} min`}. New signs appear as alerts on the Evil twins page.`;
}
async function saveAuto(enabled) {
  const adapters = S.status?.adapters.length ? [...(S.adapterSel || [])] : null;
  try {
    S.auto = await post('/api/autoscan', {
      enabled,
      interval_minutes: Number($('autoEvery').value),
      sweeps: Number($('sweeps').value),
      adapters,
    });
    renderAuto();
    if (enabled) toast(`Background scanning is on, every ${S.auto.interval_minutes} min.`);
  } catch (err) {
    toast(err.message, true);
    loadAuto();
  }
}
$('auto').onchange = e => saveAuto(e.target.checked);
$('autoEvery').onchange = () => {
  if ($('auto').checked) saveAuto(true);
};

// ---------- alerts ----------
S.alerts = { alerts: [], unread: 0 };
S.lastAlertId = null;
async function pollAlerts() {
  let x;
  try {
    x = await api('/api/alerts');
  } catch {
    return;
  }
  const newest = x.alerts[0]?.id ?? 0;
  if (S.lastAlertId != null && newest > S.lastAlertId) {
    const fresh = x.alerts.filter(a => a.id > S.lastAlertId && !a.read);
    if (fresh.length)
      toast(
        `${fresh.length} new alert${fresh.length > 1 ? 's' : ''}: ${fresh[0].ssid || 'hidden name'} is ${LEVEL[fresh[0].level].word.toLowerCase()}.`,
        fresh[0].level === 'strong',
      );
    // A background scan produced these: show its results.
    try {
      const latest = await api('/api/scans/latest');
      if (latest.scan?.id !== S.scan?.scan?.id) {
        S.scan = latest;
        twinBadge();
        if (S.view === 'scan') renderScan();
        if (S.view === 'twins') renderTwins();
      }
    } catch {}
  }
  S.lastAlertId = newest;
  S.alerts = x;
  renderAlerts();
}
function renderAlerts() {
  const box = $('alerts'),
    x = S.alerts,
    unread = x.alerts.filter(a => !a.read);
  box.hidden = !unread.length;
  if (!unread.length) return;
  box.replaceChildren(
    h(
      'div',
      { class: 'alerts-head' },
      h('h2', { id: 'h-alerts' }, `Alerts (${x.unread})`),
      h(
        'button',
        {
          type: 'button',
          class: 'ghost',
          onclick: async e => {
            await busy(e.currentTarget, async () => {
              try {
                await post('/api/alerts/read', { upto: unread[0].id });
                await pollAlerts();
              } catch (err) {
                toast(err.message, true);
              }
            });
          },
        },
        'Mark all as read',
      ),
    ),
    h(
      'ul',
      {},
      unread
        .slice(0, 10)
        .map(a =>
          h(
            'li',
            {},
            mark(a.level),
            h(
              'span',
              {},
              h('b', {}, a.ssid || 'Hidden name'),
              ' ',
              chip(a.bssid),
              ' ',
              h('span', { class: 'muted small' }, ago(a.created)),
            ),
            h('span', { class: 'small' }, a.text),
          ),
        ),
    ),
  );
}
$('scanFilter').oninput = debounce(() => filterScan());
$('onlySigns').onchange = () => filterScan();
function twinBadge() {
  const c = S.scan?.counts || {},
    n = (c.strong || 0) + (c.some || 0),
    b = $('twinCount');
  b.hidden = !n;
  b.textContent = n;
  b.classList.toggle('amber', !c.strong && n > 0);
  b.title = n ? `${c.strong || 0} suspicious, ${c.some || 0} inconclusive` : '';
}
function tile(n, label, cls) {
  return h('div', { class: 'tile' + (cls ? ' ' + cls : '') }, h('b', {}, n), h('span', {}, label));
}
// ---------- first run ----------
const seenFlag = k => localStorage.getItem('firasa.' + k) === '1',
  setFlag = k => localStorage.setItem('firasa.' + k, '1');
async function renderFirstRun() {
  const box = $('firstRun');
  if (seenFlag('firstrun.done')) {
    box.hidden = true;
    return;
  }
  if (!S.inventory)
    try {
      S.inventory = await api('/api/inventory');
    } catch {}
  const steps = [
    [!!S.scan?.scan, 'Scan nearby networks', 'Press Scan now. Your computer runs the same scan as its Wi-Fi menu.', null],
    [seenFlag('twins.seen'), 'Check the evil-twin view', 'See which names have signs and what to do about each one.', () => go('twins')],
    [
      !!S.inventory?.groups?.length,
      'Add your own network',
      'Register your network and its access points, so copies of it stand out.',
      () => go('inventory'),
    ],
  ];
  if (steps.every(s => s[0])) {
    setFlag('firstrun.done');
    box.hidden = true;
    return;
  }
  box.hidden = false;
  box.replaceChildren(
    h(
      'div',
      { class: 'fr-head' },
      h('h2', {}, 'Getting started'),
      h(
        'button',
        {
          type: 'button',
          class: 'quiet',
          onclick: () => {
            setFlag('firstrun.done');
            box.hidden = true;
          },
        },
        'Hide',
      ),
    ),
    h(
      'ol',
      {},
      steps.map(([done, title, text, act]) =>
        h(
          'li',
          { class: done ? 'done' : '' },
          h('span', { class: 'fr-mark', 'aria-hidden': 'true' }, done ? '✓' : ''),
          h('div', {}, h('b', {}, title, done ? h('span', { class: 'sr' }, ' (done)') : null), h('span', { class: 'muted small' }, text)),
          act && !done ? h('button', { type: 'button', onclick: act }, 'Open') : null,
        ),
      ),
    ),
  );
}
function renderScan() {
  const r = S.scan,
    box = $('networks');
  $('scanTiles').replaceChildren();
  $('notProof').hidden = !r?.scan;
  if (!r?.scan) {
    box.replaceChildren(
      h(
        'div',
        { class: 'empty' },
        h('b', {}, 'No scans yet'),
        S.status?.available
          ? `Choose an adapter and press Scan now. It takes about ${est(Number($('sweeps').value))} seconds.`
          : 'Run FiRasa directly on a computer with Wi-Fi to scan.',
      ),
    );
    return;
  }
  const c = r.counts;
  $('scanTiles').append(
    tile(c.aps, 'Access points'),
    tile(c.networks, 'Network names'),
    tile(c.strong, '! Suspicious', 'strong'),
    tile(c.some, '? Inconclusive', 'some'),
    tile(c.new, 'New since earlier scans'),
  );
  const nets = [...r.networks, ...(r.hidden.length ? [{ ssid: null, level: 'none', signs: [], aps: r.hidden, inventory: 'none' }] : [])];
  keepFocus(() =>
    box.replaceChildren(
      h(
        'p',
        { class: 'muted small scanmeta' },
        'Last scan ',
        when(r.scan.finished, true),
        ` · ${r.scan.sweeps} pass${r.scan.sweeps > 1 ? 'es' : ''} · `,
        r.scan.adapters.map(a => a.label).join(', ') || 'default adapter',
      ),
      h(
        'div',
        { class: 'empty', id: 'noMatch', hidden: true },
        h('b', {}, 'Nothing matches'),
        'Clear the filter to see every access point.',
      ),
      ...nets.map(netCard),
    ),
  );
  filterScan();
}
function filterScan() {
  const q = $('scanFilter').value.trim().toLowerCase(),
    only = $('onlySigns').checked;
  let shown = 0;
  for (const card of document.querySelectorAll('#networks article.net')) {
    const ok = (!only || card.dataset.level !== 'none') && (!q || card.dataset.search.includes(q));
    card.hidden = !ok;
    shown += ok;
  }
  const nm = $('noMatch');
  if (nm) nm.hidden = shown > 0;
}
function netCard(n) {
  const lv = LEVEL[n.level];
  const head = h(
    'div',
    { class: 'net-head' },
    h('h2', {}, n.ssid ?? 'Hidden network names'),
    h('span', { class: 'badge ' + lv.cls }, lv.mark + ' ' + lv.word),
    n.inventory !== 'none'
      ? h('span', { class: 'badge info' }, n.inventory === 'complete' ? 'Inventory complete' : 'Partial inventory')
      : null,
    h('span', { class: 'grow' }),
    h('span', { class: 'muted small' }, `${n.aps.length} access point${n.aps.length > 1 ? 's' : ''}`),
    n.level !== 'none'
      ? h('button', { class: 'quiet', type: 'button', 'data-key': 'cmp:' + n.ssid, onclick: () => go('twins', n.ssid) }, 'Compare')
      : null,
  );
  const card = h(
    'article',
    {
      class: 'net ' + (n.level === 'none' ? '' : n.level),
      'aria-label': n.ssid ?? 'Hidden network names',
      'data-level': n.level,
      'data-search': ((n.ssid || '') + ' ' + n.aps.map(a => a.bssid).join(' ')).toLowerCase(),
    },
    head,
  );
  if (n.signs.length) card.append(signList(n.signs));
  card.append(
    h(
      'div',
      { class: 'aprow aphead', 'aria-hidden': 'true' },
      h('span', {}, 'Signal'),
      h('span', {}, 'Address'),
      h('span', {}, 'Security'),
      h('span', {}, 'Band'),
      h('span', {}, 'Wi-Fi'),
      h('span', {}),
    ),
  );
  for (const a of n.aps) card.append(apRow(a, n));
  return card;
}
function apStatus(a) {
  if (a.acknowledged) return h('span', { class: 'badge info' }, 'Known neighbour');
  if (a.new) return h('span', { class: 'badge info' }, 'New');
  if ((a.version || 1) > 1) return h('span', { class: 'badge some' }, `? Fingerprint v${a.version}`);
  return h('span', { class: 'muted small' }, `Seen in ${a.scans_seen} scans`);
}
function apRow(a, n) {
  const row = h(
    'div',
    { class: 'aprow flag-' + (a.flag || 'none') },
    sigCell(a.rssi),
    h('div', {}, h('span', { class: 'mono' }, a.bssid), h('br'), apStatus(a)),
    secCell(a.fp),
    h(
      'div',
      { class: 'small' },
      (a.bands || []).join(', ') || '—',
      h('br'),
      h('span', { class: 'muted' }, a.channels?.length ? 'Channel ' + a.channels.join(', ') : ''),
    ),
    h('div', { class: 'small' }, gen(a.fp, a.bands)),
    h(
      'div',
      { class: 'ap-actions' },
      a.ssid && a.inventory !== 'approved'
        ? h('button', { type: 'button', 'data-key': 'add:' + a.bssid, onclick: () => addToInventory(a) }, 'Add to inventory')
        : invBadge(a),
      h('button', { type: 'button', class: 'quiet', 'data-key': 'fp:' + a.bssid, onclick: () => go('aps', a.bssid) }, 'Fingerprint'),
    ),
  );
  const mine = (n?.signs || []).filter(s => s.bssids.includes(a.bssid));
  if (a.acknowledged)
    return h(
      'div',
      { class: 'apwrap' },
      row,
      h(
        'div',
        { class: 'guide quiet-guide' },
        h(
          'span',
          { class: 'muted small' },
          'Marked as a known neighbour' +
            (a.acknowledged.note ? `: ${a.acknowledged.note}` : '') +
            '. Its signs stay hidden while its fingerprint is unchanged. ',
        ),
        h(
          'button',
          { type: 'button', class: 'quiet', 'data-key': 'undo:' + a.bssid, onclick: e => acknowledge(a, 'revoked', null, e.currentTarget) },
          'Undo',
        ),
      ),
    );
  if (!mine.length) return row;
  return h('div', { class: 'apwrap' }, row, guidePanel(a, mine));
}
function guidePanel(a, mine) {
  const note = h('input', {
    type: 'text',
    maxlength: 200,
    placeholder: 'Note, e.g. "café next door" (optional)',
    'aria-label': 'Note for ' + a.bssid,
  });
  return h(
    'details',
    { class: 'guide' },
    h('summary', { 'data-key': 'guide:' + a.bssid }, 'What should I do?'),
    h(
      'ul',
      {},
      [...new Set(mine.map(s => s.code))].map(c => h('li', {}, GUIDE[c] || '')),
    ),
    h(
      'div',
      { class: 'guide-actions' },
      a.ssid && a.inventory !== 'approved'
        ? h('button', { type: 'button', onclick: () => addToInventory(a) }, 'It is mine: add to inventory')
        : null,
      h(
        'span',
        { class: 'ack' },
        note,
        h(
          'button',
          { type: 'button', onclick: e => acknowledge(a, 'neighbour', note.value.trim() || null, e.currentTarget) },
          'Mark as known neighbour',
        ),
      ),
      h('button', { type: 'button', class: 'quiet', onclick: () => go('aps', a.bssid) }, 'See fingerprint history'),
    ),
    h(
      'p',
      { class: 'muted small' },
      "Marking it hides its signs until its fingerprint changes. Do this only for access points you know, such as a neighbour's router.",
    ),
  );
}
async function acknowledge(a, kind, note, btn) {
  if (
    kind === 'neighbour' &&
    !confirm(`Mark ${a.bssid} (${a.ssid || 'hidden'}) as a known neighbour? Its signs will be hidden until its fingerprint changes.`)
  )
    return;
  await busy(btn, async () => {
    try {
      await post('/api/aps/' + encodeURIComponent(a.bssid) + '/ack', { kind, note });
      S.scan = await api('/api/scans/' + S.scan.scan.id);
      toast(kind === 'revoked' ? `${a.bssid} is no longer marked as known.` : `${a.bssid} marked as a known neighbour.`);
      renderScan();
      twinBadge();
      if (S.view === 'twins') renderTwins();
      const next = document.querySelector(
        `#view-${S.view} [data-key="${CSS.escape((kind === 'revoked' ? 'guide:' : 'undo:') + a.bssid)}"]`,
      );
      next?.focus();
    } catch (e) {
      toast(e.message, true);
    }
  });
}

// ---------- Evil twins page ----------
async function loadTwins() {
  setFlag('twins.seen');
  if (!S.scan) {
    S.scan = await api('/api/scans/latest');
    twinBadge();
  }
  renderTwins();
}
const ROWS = [
  ['Security', a => secInfo(a.fp).text, 1],
  ['Mgmt-frame protection', a => a.fp.pmf || '—', 1],
  ['Wi-Fi generation', a => gen(a.fp, a.bands), 1],
  ['Beacon interval', a => (a.fp.beacon_interval ? a.fp.beacon_interval + ' TU' : '—'), 1],
  ['Vendor tags', a => [...new Set((a.fp.vendor_elements || []).map(v => v.slice(0, 6)))].join(' ') || '—', 1],
  ['Supported rates', a => (a.fp.rates || []).map(r => r / 2).join(', ') || '—', 1],
  ['Country', a => a.fp.country || '—', 1],
  ['Band and channel', a => (a.bands || []).join(', ') + (a.channels?.length ? ' · ch ' + a.channels.join(', ') : ''), 0],
  ['Signal', a => (a.rssi == null ? '—' : a.rssi + ' dBm'), 0],
  ['Beacon clock spread', a => (a.tsf_spread_ms == null ? '—' : (a.tsf_spread_ms / 1000).toFixed(1) + ' s'), 0],
  ['Inventory', a => (a.acknowledged ? 'Known neighbour' : a.inventory), 0],
  ['First seen', a => (a.first_seen ? ago(a.first_seen) : '—'), 0],
  ['Fingerprint version', a => 'v' + (a.version || 1), 0],
];
function renderTwins() {
  const box = $('twins');
  const r = S.scan;
  if (!r?.scan) {
    box.replaceChildren(h('div', { class: 'empty' }, h('b', {}, 'No scan yet'), 'Run a scan from the Scan page first.'));
    return;
  }
  const nets = r.networks.filter(n => n.level !== 'none');
  const focus = decodeURIComponent(location.hash.split('/')[1] || '');
  if (!nets.length) {
    box.replaceChildren(
      h(
        'div',
        { class: 'empty' },
        h('b', {}, 'No signs found in this scan'),
        'None of the ',
        String(r.counts.networks),
        ' network names in the scan from ',
        when(r.scan.finished, true),
        ' shows signs of an evil twin. That is not proof they are safe: FiRasa can only judge what access points advertise.',
      ),
    );
    return;
  }
  const cards = [];
  for (const n of nets) {
    const imitated = n.imitates ? r.networks.find(x => x.ssid === n.imitates) : null;
    // A lookalike is compared with the network it imitates; the reference column comes from that network.
    const pool = imitated ? [...imitated.aps, ...n.aps] : n.aps;
    const ref =
      pool.find(a => a.inventory === 'approved') ||
      (imitated
        ? [...imitated.aps].sort((x, y) => (y.scans_seen || 0) - (x.scans_seen || 0))[0]
        : [...n.aps].sort((x, y) => (y.scans_seen || 0) - (x.scans_seen || 0) || (x.first_seen || 0) - (y.first_seen || 0))[0]);
    const card = h(
      'article',
      { class: 'twin', id: 'twin-' + encodeURIComponent(n.ssid) },
      h(
        'div',
        { class: 'twin-head' },
        h('h2', {}, n.ssid),
        h('span', { class: 'twin-level ' + n.level }, LEVEL[n.level].mark + ' ' + LEVEL[n.level].word),
        h(
          'span',
          { class: 'muted small' },
          imitated
            ? `compared with “${imitated.ssid}”, the name it imitates`
            : `${n.aps.length} access points · compared with ${ref.bssid}` +
                (ref.inventory === 'approved' ? ' (approved)' : ' (seen longest)'),
        ),
      ),
      signList(n.signs),
    );
    if (n.imitates && !imitated)
      card.append(
        h('p', { class: 'muted small lens-note' }, `“${n.imitates}” is not in this scan, so only this name's access points are shown.`),
      );
    const colName = a => (imitated && imitated.aps.includes(a) ? imitated.ssid : null);
    const thead = h(
      'thead',
      {},
      h(
        'tr',
        {},
        h('th', { scope: 'col' }, 'Field'),
        pool.map(a =>
          h(
            'th',
            { scope: 'col', class: 'colhead' },
            a.bssid,
            h('small', {}, a === ref ? 'Reference' : a.flag !== 'none' ? LEVEL[a.flag].mark + ' ' + LEVEL[a.flag].word : ''),
            colName(a) ? h('small', {}, '“' + colName(a) + '”') : null,
          ),
        ),
      ),
    );
    const tbody = h(
      'tbody',
      {},
      ROWS.map(([label, fn, cmp]) =>
        h(
          'tr',
          {},
          h('th', { scope: 'row' }, label),
          pool.map(a => {
            const v = fn(a);
            return h('td', { class: cmp && a !== ref && v !== fn(ref) ? 'lens-diff' : '' }, v);
          }),
        ),
      ),
    );
    card.append(
      h('div', { class: 'lens-wrap' }, h('table', { class: 'lens' }, thead, tbody)),
      h(
        'div',
        { class: 'lens-guide' },
        n.aps.filter(a => a.flag !== 'none').map(a => apRow(a, n)),
      ),
    );
    cards.push(card);
  }
  keepFocus(() => box.replaceChildren(...cards));
  if (focus) {
    const el = document.getElementById('twin-' + encodeURIComponent(focus));
    if (el) el.scrollIntoView({ block: 'start' });
  }
}

// ---------- Fingerprints page ----------
S.aps = [];
S.apSel = null;
async function renderRetention() {
  const f = $('retention');
  let x;
  try {
    x = await api('/api/settings');
  } catch {
    return;
  }
  const inp = h('input', {
    type: 'number',
    id: 'retDays',
    min: 0,
    max: 3650,
    step: 1,
    value: x.retention_days,
    'aria-describedby': 'retHint',
  });
  f.replaceChildren(
    h('label', { for: 'retDays' }, 'Keep scan data for'),
    inp,
    h('span', {}, 'days'),
    h('button', { type: 'submit', class: 'quiet' }, 'Save'),
    h('span', { class: 'muted small', id: 'retHint' }, x.retention_days ? 'Older sightings are deleted daily.' : '0 keeps everything.'),
  );
  f.onsubmit = e => {
    e.preventDefault();
    const d = Number(inp.value);
    if (!Number.isInteger(d) || d < 0 || d > 3650) {
      toast('Enter a whole number of days from 0 to 3650.', true);
      inp.focus();
      return;
    }
    busy(e.submitter, async () => {
      try {
        const r = await post('/api/settings', { retention_days: d });
        const n = Object.values(r.purge.deleted || {}).reduce((a, b) => a + b, 0);
        toast(
          d
            ? `Scan data is now kept for ${d} days.` + (n ? ` ${n} expired records deleted.` : '')
            : 'Scan data is now kept until you delete it.',
        );
        await loadAps();
      } catch (err) {
        toast(err.message, true);
      }
    });
  };
}
async function loadAps() {
  S.aps = await api('/api/aps');
  renderRetention();
  const arg = decodeURIComponent(location.hash.split('/')[1] || '');
  renderAps();
  if (arg) showAp(arg);
  else if (!S.apSel) $('apDetail').replaceChildren(h('p', { class: 'muted' }, 'Select an access point to see its fingerprint history.'));
}
$('apFilter').oninput = debounce(() => filterAps());
function filterAps() {
  const q = $('apFilter').value.trim().toLowerCase();
  let n = 0;
  for (const tr of document.querySelectorAll('#apTable tbody tr')) {
    const ok = !q || tr.dataset.search.includes(q);
    tr.hidden = !ok;
    n += ok;
  }
  $('apCount').textContent = `${n} of ${S.aps.length} access points`;
}
function renderAps() {
  if (!S.aps.length) {
    $('apTable').replaceChildren(
      h('div', { class: 'empty' }, h('b', {}, 'No fingerprints yet'), 'Every scan adds the access points it sees.'),
    );
    return;
  }
  const rows = S.aps.map(a => {
    const tr = h(
      'tr',
      {
        tabindex: '0',
        'data-key': 'ap:' + a.bssid,
        'data-search': ((a.ssid || '') + ' ' + a.bssid).toLowerCase(),
        'aria-selected': String(a.bssid === S.apSel),
        onclick: () => go('aps', a.bssid),
        onkeydown: e => {
          if (e.key === 'Enter') go('aps', a.bssid);
        },
      },
      h('td', {}, sigCell(a.rssi)),
      h('td', {}, a.ssid || h('span', { class: 'muted' }, 'Hidden')),
      h('td', { class: 'mono' }, a.bssid),
      h('td', {}, secCell(a.fp)),
      h('td', {}, gen(a.fp, a.band ? [a.band] : [])),
      h(
        'td',
        {},
        a.acknowledged
          ? h('span', { class: 'badge info' }, 'Known neighbour')
          : a.versions > 1
            ? h('span', { class: 'badge some' }, `? ${a.versions} versions`)
            : h('span', { class: 'badge ok' }, '✓ 1 version'),
      ),
      h('td', {}, String(a.scans)),
      h('td', {}, ago(a.last_seen)),
    );
    return tr;
  });
  keepFocus(() =>
    $('apTable').replaceChildren(
      h(
        'div',
        { class: 'tablewrap aptable' },
        h(
          'table',
          { class: 'lib' },
          h(
            'thead',
            {},
            h(
              'tr',
              {},
              ['Signal', 'Name', 'Address', 'Security', 'Wi-Fi', 'Fingerprint', 'Scans', 'Last seen'].map(x =>
                h('th', { scope: 'col' }, x),
              ),
            ),
          ),
          h('tbody', {}, rows),
        ),
      ),
    ),
  );
  filterAps();
}
const FPF = [
  ['ssid', 'Name'],
  ['security', 'Security'],
  ['pmf', 'Mgmt-frame protection'],
  ['protocol', 'Capabilities'],
  ['beacon_interval', 'Beacon interval (TU)'],
  ['vendor_elements', 'Vendor tags'],
  ['rates', 'Rates (×0.5 Mb/s)'],
  ['country', 'Country'],
  ['source', 'Read from'],
];
async function showAp(bssid) {
  S.apSel = bssid;
  renderAps();
  const box = $('apDetail');
  try {
    const d = await api('/api/aps/' + encodeURIComponent(bssid));
    const vers = d.fingerprints.map((f, i) => {
      const prev = d.fingerprints[i - 1]?.data;
      return h(
        'div',
        { class: 'fpver' },
        h('b', {}, i === 0 ? 'First fingerprint' : 'Version ' + (i + 1)),
        ' ',
        h('span', { class: 'muted small' }, 'from ', when(f.first_seen), ` · ${f.sightings} sightings`),
        h(
          'dl',
          {},
          FPF.map(([k, l]) => {
            const v = Array.isArray(f.data[k]) ? f.data[k].join(' ') : f.data[k];
            const pv = prev ? (Array.isArray(prev[k]) ? prev[k].join(' ') : prev[k]) : v;
            return [h('dt', {}, l), h('dd', { class: prev && pv !== v ? 'changed' : '' }, v == null || v === '' ? '—' : String(v))];
          }),
        ),
      );
    });
    box.replaceChildren(
      h('h2', { class: 'mono', style: 'font-size:16px;margin-bottom:4px' }, d.bssid),
      h(
        'p',
        { class: 'muted small', style: 'margin-bottom:14px' },
        d.fingerprints.length > 1
          ? `? The fingerprint changed ${d.fingerprints.length - 1} time${d.fingerprints.length > 2 ? 's' : ''}. Changed values are marked.`
          : '✓ The fingerprint has not changed.',
      ),
      ...vers,
      h('button', { type: 'button', class: 'danger-quiet', onclick: e => forgetAp(d.bssid, e.currentTarget) }, 'Forget this access point'),
      h('h3', { style: 'margin-top:8px' }, 'Recent sightings'),
      h(
        'ul',
        { class: 'sightings' },
        d.recent.map(s =>
          h(
            'li',
            {},
            when(s.seen, true),
            h('span', {}, s.sensor),
            h('span', {}, s.rssi == null ? '—' : s.rssi + ' dBm'),
            h('span', {}, s.channel ? 'ch ' + s.channel : ''),
          ),
        ),
      ),
    );
    // The history panel sits under the table, so bring it into view when it is off screen.
    if (box.getBoundingClientRect().top > innerHeight - 80) {
      box.scrollIntoView({ block: 'nearest', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
    }
  } catch (e) {
    box.replaceChildren(h('p', { class: 'muted' }, e.message));
  }
}

async function forgetAp(bssid, btn) {
  if (!confirm(`Delete every sighting and fingerprint of ${bssid}? This cannot be undone. Your inventory is not changed.`)) return;
  await busy(btn, async () => {
    try {
      const r = await post('/api/aps/' + encodeURIComponent(bssid) + '/forget', {});
      const n = (k, w) => `${r.deleted[k]} ${w}${r.deleted[k] === 1 ? '' : 's'}`;
      toast(`Deleted ${n('sightings', 'sighting')} and ${n('fingerprints', 'fingerprint')} of ${bssid}.`);
      S.apSel = null;
      S.scan = null;
      go('aps');
    } catch (e) {
      toast(e.message, true);
    }
  });
}
// ---------- prefill the inventory from a scanned access point ----------
S.prefill = null;
function addToInventory(a) {
  if (
    a.flag &&
    a.flag !== 'none' &&
    !confirm(
      `${a.bssid} is flagged as ${LEVEL[a.flag].word.toLowerCase()}. Add it to the approved inventory only if you have confirmed on your router or controller that it is yours. Continue?`,
    )
  )
    return;
  S.prefill = a;
  go('inventory');
}
const _loadInventory = loadInventory;
loadInventory = async function () {
  await _loadInventory();
  const a = S.prefill;
  if (!a) return;
  if (!S.inventory.groups.some(g => g.ssid === a.ssid)) {
    seg(false);
    buildFields($('groupFields'), 'g_', GROUP, { ssid: a.ssid, effective_at: Date.now() / 1000 });
    toast(`Step 1 of 2: register ${a.ssid} as a protected network. The access point form follows.`);
    $('groupForm').scrollIntoView({ block: 'start' });
    return;
  }
  S.prefill = null;
  seg(true);
  const fp = a.fp;
  buildFields($('profileFields'), 'p_', PROFILE, {
    ssid: a.ssid,
    bssid: a.bssid,
    security: fp.security && fp.security !== 'legacy-or-unknown' ? fp.security : '',
    pmf: fp.pmf || '',
    protocol: fp.protocol || '',
    channel: a.channels?.[0] ?? '',
    beacon_interval: fp.beacon_interval ?? '',
    effective_at: Date.now() / 1000,
  });
  toast('Prefilled from the scan. Confirm it against an independent record, add that record as the source, then save.');
  $('profileForm').scrollIntoView({ block: 'start' });
};

// ---------- health ----------
async function health() {
  try {
    const r = await fetch('/healthz');
    const ok = r.ok;
    let x = {};
    try {
      x = await r.json();
    } catch {}
    $('healthDot').classList.toggle('off', !ok);
    $('healthText').textContent = ok
      ? 'Local service running'
      : x.reason === 'integrity'
        ? 'Database integrity check failed'
        : 'Database unavailable';
  } catch {
    $('healthDot').classList.add('off');
    $('healthText').textContent = 'Service not reachable';
  }
}

route();
refreshPending();
health();
if (S.view !== 'scan')
  api('/api/scans/latest')
    .then(r => {
      S.scan = r;
      twinBadge();
    })
    .catch(() => {});
pollAlerts();
setInterval(() => {
  health();
  if (!document.hidden) {
    pollAlerts();
    if (S.view === 'scan') loadAuto();
  }
  if (S.view === 'evidence' && !document.hidden) loadRuns().catch(() => {});
}, 15000);
