'use strict';
const $ = (id) => document.getElementById(id);
const token = location.hash.slice(1);
let info, place, c; // c: the choices that are sent to the builder

async function api(method, path, body) {
  let r;
  try {
    r = await fetch('/api/' + path, { method, headers: { 'X-Token': token, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  } catch {
    screen('bye');
    throw new Error('The builder is closed.');
  }
  if (r.status === 403) throw new Error('Open the builder again: this page is from an earlier time.');
  const out = await r.json();
  if (!r.ok) throw new Error(out.error);
  return out;
}

const step = { where: 1, address: 2, ready: 2, build: 3, failed: 3, done: 3, bye: 0 };
function screen(name) {
  for (const s of document.querySelectorAll('main > section')) s.hidden = s.id !== 's-' + name;
  [...$('dots').children].forEach((d, i) => d.classList.toggle('on', i < step[name]));
  $('quit').hidden = name === 'bye' || name === 'build';
  window.scrollTo(0, 0);
  const h = document.querySelector('#s-' + name + ' h1');
  if (name === 'address') $('address').focus(); else h.focus();
}

// ---- 1: where ----
function choose(p) {
  place = p;
  c = structuredClone(info.places[p]);
  if (p === 'here') return ready();
  for (const e of document.querySelectorAll('[data-for]')) e.hidden = e.dataset.for !== p;
  $('address').value = c.address;
  $('address-error').textContent = '';
  screen('address');
}

// ---- 2: address ----
$('address-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  // People paste what the browser shows; only the name matters.
  c.address = $('address').value.trim().replace(/^https?:\/\//i, '').replace(/[/:].*$/, '');
  $('address').value = c.address;
  try {
    await api('POST', 'check', c);
    ready();
  } catch (err) {
    $('address-error').textContent = err.message;
    $('address').focus();
  }
});

$('address').addEventListener('input', () => { $('address-error').textContent = ''; });

// ---- 3: ready ----
const runners = {
  linux: [['systemd', 'By itself, also after a restart'], ['script', 'Only while I run start.sh'], ['pm2', 'With pm2']],
  windows: [['service', 'By itself, also after a restart'], ['script', 'Only while start.bat is open'], ['pm2', 'With pm2']],
  darwin: [['script', 'Only while I run start.sh'], ['pm2', 'With pm2']],
};
function ready() {
  $('runner').replaceChildren(...runners[c.os].map(([v, t]) => new Option(t, v, false, v === c.runner)));
  document.querySelector('[data-show=chip]').hidden = place === 'here';
  $('arch').value = c.arch;
  $('port').value = c.port;
  $('mtls').value = c.mtls_port;
  $('network').checked = c.network;
  $('address2').value = c.address === 'localhost' ? '' : c.address;
  $('others').value = c.others;
  $('https').checked = c.https;
  for (const box of document.querySelectorAll('#features input')) box.checked = !c.features_off.includes(box.value);
  $('more').open = false;
  screen('ready');
  refresh();
}
function readMore() {
  c.arch = $('arch').value;
  c.runner = $('runner').value;
  c.port = Number($('port').value);
  c.mtls_port = Number($('mtls').value);
  c.network = $('network').checked;
  c.address = $('address2').value.trim();
  c.others = $('others').value;
  c.https = c.network && $('https').checked;
  c.features_off = [...document.querySelectorAll('#features input')].filter((b) => !b.checked).map((b) => b.value);
}
let asked = 0;
async function refresh() {
  $('net').hidden = !c.network;
  const n = ++asked;
  let out, err;
  try { out = await api('POST', 'check', c); } catch (e) { err = e; }
  if (n !== asked) return; // a newer answer is on its way
  $('ready-error').textContent = err ? err.message : '';
  $('build').disabled = !!err || !!info.problem;
  if (out) {
    $('r-target').textContent = place === 'here' ? 'this computer' : out.target.replace(' (amd64)', '').replace('arm64', 'ARM');
    $('r-url').textContent = out.url;
  }
}
$('network').addEventListener('change', () => {
  if ($('network').checked) {
    $('https').checked = true;
    if (!$('address2').value && info.addresses.length) $('address2').value = info.addresses[0];
  }
});
$('more').addEventListener('input', () => { readMore(); refresh(); });
$('more').addEventListener('change', () => { readMore(); refresh(); });
$('build').addEventListener('click', async () => {
  $('build').disabled = true;
  try {
    await api('POST', 'build', c);
    watch();
  } catch (err) {
    $('ready-error').textContent = err.message;
  }
  $('build').disabled = false;
});

// ---- 4: build ----
const plain = [[/^Build the web app/, 'Making the pages'], [/^Make ceci/, 'Making the program'], [/^Write config/, 'Writing your settings'], [/^Pack/, 'Packing it into one file'], [/^Test/, 'Checking that it works']];
const words = (name) => (plain.find(([re]) => re.test(name)) || [0, name])[1];
function drawSteps(steps) {
  const ul = $('steps');
  steps.forEach((s, i) => {
    const li = ul.children[i] || ul.appendChild(document.createElement('li'));
    const text = words(s.name);
    if (li.textContent !== text) li.textContent = text;
    li.className = !s.done ? '' : s.ok ? 'ok' : 'bad';
  });
  while (ul.children.length > steps.length) ul.lastChild.remove();
}
async function watch() {
  $('steps').replaceChildren();
  $('stop').disabled = false;
  screen('build');
  for (;;) {
    let j;
    try { j = await api('GET', 'job'); } catch { return; }
    drawSteps(j.steps);
    if (j.state === 'done') return done(j);
    if (j.state === 'failed') {
      $('why').textContent = j.error;
      return screen('failed');
    }
    await new Promise((ok) => setTimeout(ok, 400));
  }
}
$('stop').addEventListener('click', () => { $('stop').disabled = true; api('POST', 'cancel').catch(() => {}); });
$('again').addEventListener('click', () => (c ? ready() : screen('where')));
$('copy-why').addEventListener('click', () => copy($('copy-why'), $('why').textContent));

// ---- 5: done ----
async function copy(button, text) {
  const before = button.textContent;
  try { await navigator.clipboard.writeText(text); button.textContent = 'Copied ✓'; } catch { button.textContent = 'Press Ctrl+C'; }
  setTimeout(() => { button.textContent = before; }, 1600);
}
function done(j) {
  $('file').textContent = j.file.split(/[\\/]/).pop();
  $('size').textContent = '(' + j.size + ')';
  $('tested').textContent = j.tried ? 'We started it, signed in and saved something. It works.' : 'We checked the file. It starts for the first time on the other computer.';
  const needsUser = j.next.some((s) => /\bYOU@/.test(s.command || ''));
  $('who').hidden = $('terminal').hidden = !needsUser;
  $('next').replaceChildren(...j.next.map((s) => {
    const li = document.createElement('li');
    li.append(s.text);
    if (s.command) {
      const box = document.createElement('div'), code = document.createElement('code'), b = document.createElement('button');
      box.className = 'cmd';
      const fill = () => {
        const u = $('user').value.trim();
        code.textContent = /^[A-Za-z0-9._-]+$/.test(u) ? s.command.replace(/\bYOU@/, () => u + '@') : s.command;
      };
      fill();
      $('user').addEventListener('input', fill);
      b.type = 'button';
      b.textContent = 'Copy';
      b.addEventListener('click', () => {
        if (code.textContent.includes('YOU@')) { $('user').focus(); return; } // the name is needed first
        copy(b, code.textContent);
      });
      box.append(code, b);
      li.append(box);
    }
    if (s.link) {
      const a = document.createElement('a');
      a.href = a.textContent = s.link;
      a.target = '_blank';
      a.rel = 'noreferrer';
      li.append(document.createElement('br'), a);
    }
    return li;
  }));
  screen('done');
}
$('show').addEventListener('click', () => api('POST', 'show').catch(() => {}));
$('restart').addEventListener('click', load);
$('quit').addEventListener('click', async () => {
  await api('POST', 'quit').catch(() => {});
  screen('bye');
});
for (const b of document.querySelectorAll('.back')) b.addEventListener('click', () => (b.closest('#s-ready') && place && place !== 'here' ? (c.address && ($('address').value = c.address), screen('address')) : screen('where')));
for (const b of document.querySelectorAll('.card')) b.addEventListener('click', () => choose(b.dataset.place));
$('last').addEventListener('click', () => {
  c = structuredClone(info.last);
  place = '';
  ready();
});

async function load() {
  try {
    info = await api('GET', 'start');
  } catch (err) {
    $('why').textContent = err.message;
    return screen('failed');
  }
  $('problem').hidden = !info.problem;
  if (info.problem) {
    $('problem').querySelector('span').textContent = info.problem;
    $('problem').querySelector('a').href = info.link;
  }
  if (info.system !== 'windows') { $('term-name').textContent = 'a terminal'; $('opener').textContent = 'build.sh'; }
  $('last').hidden = !info.last;
  if (info.last) $('last').querySelector('span').textContent = { linux: 'Linux', windows: 'Windows', darwin: 'Mac' }[info.last.os] + ', ' + info.last_url;
  $('addresses').replaceChildren(...info.addresses.map((a) => new Option(a)));
  $('features').replaceChildren(...info.features.map((f) => {
    const l = document.createElement('label'), i = document.createElement('input'), s = document.createElement('span');
    l.className = 'switch';
    i.type = 'checkbox';
    i.value = f.name;
    s.textContent = f.title;
    l.append(i, s);
    return l;
  }));
  // A reload in the middle of a build goes back to it.
  const j = await api('GET', 'job').catch(() => null);
  if (j && j.state === 'running') return watch();
  screen('where');
}
load();
