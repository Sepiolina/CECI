<script lang="ts">
  import { onMount } from 'svelte';
  import { api, ApiError, enc, scoped, type Collection, type Item } from '../lib/api';
  import { link, navigate } from '../lib/router.svelte';
  import { ask, can, loadEnvs, toast, toastError, ui } from '../lib/state.svelte';
  import { ago, preview, remaining, stamp, copy } from '../lib/util';
  import Icon from '../lib/components/Icon.svelte';
  import Switch from '../lib/components/Switch.svelte';
  import EnvTag from '../lib/components/EnvTag.svelte';
  import Modal from '../lib/components/Modal.svelte';

  let { env, name }: { env: string; name: string } = $props();

  let coll = $state<Collection | null>(null);
  let items = $state<Item[]>([]);
  let cursor = $state('');
  let prefix = $state('');
  let labelFilter = $state('');
  let auto = $state(true);
  let live = $state(false);
  let now = $state(Date.now());
  let loading = $state(false);

  // editor drawer
  let editing = $state<{ isNew: boolean; key: string; value: string; ttl: string; ttlMode: 'keep' | 'set' | 'none' | 'default'; labels: string; rev: number; access: 'shared' | 'private' } | null>(null);
  let settingsOpen = $state(false);
  let sf = $state({ description: '', default_ttl: '', max_ttl: '', audit_reads: '', rls: { read: '', create: '', write: '', delete: '' } });
  let rt = $state({ action: 'read', principal: '', key: '', labels: '' });
  let rtResult = $state<Record<string, any> | null>(null);

  const base = $derived(`/v1/envs/${enc(env)}`);
  const kvBase = $derived(`${base}/kv/${enc(name)}`);
  const writable = $derived(can('write'));

  $effect(() => {
    ui.activeEnv = env;
    return () => (ui.activeEnv = '');
  });

  async function loadColl() {
    coll = await api.get<Collection>(`${base}/collections/${enc(name)}`);
  }

  async function load(more = false) {
    loading = true;
    try {
      const params = new URLSearchParams({ limit: '100' });
      if (prefix) params.set('prefix', prefix);
      if (more && cursor) params.set('cursor', cursor);
      for (const l of labelFilter.split(/[\s,]+/).filter((x) => x.includes('='))) params.append('label', l);
      const r = await api.get<{ items: Item[]; next_cursor: string }>(`${kvBase}?${params}`);
      items = more ? [...items, ...r.items] : r.items;
      cursor = r.next_cursor;
    } catch (e) {
      toastError(e);
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    loadColl().then(() => load(), (e) => { toastError(e); navigate('/collections', true); });
    const tick = setInterval(() => (now = Date.now()), 1000);
    // Live: the server pushes each change to this collection; reload the
    // list shortly after (several changes at once cause one reload).
    let es: EventSource | null = null;
    let pending: ReturnType<typeof setTimeout> | null = null;
    const changed = () => {
      if (!auto || editing || cursor) return;
      if (pending) clearTimeout(pending);
      pending = setTimeout(() => { load(); loadColl().catch(() => {}); }, 250);
    };
    const connect = () => {
      es?.close();
      es = new EventSource(scoped(`${kvBase}?watch=1`));
      for (const ev of ['put', 'delete', 'expire', 'reload']) es.addEventListener(ev, changed);
      es.addEventListener('reconnect', () => setTimeout(connect, 500));
      es.onopen = () => (live = true);
      es.onerror = () => (live = false); // the browser retries by itself
    };
    connect();
    return () => { clearInterval(tick); es?.close(); if (pending) clearTimeout(pending); };
  });

  // Hide keys that expired since the last fetch.
  const visible = $derived(items.filter((i) => i.expires_at === null || i.expires_at > now));

  function fmtValue(v: unknown): string {
    if (coll?.value_type === 'json') {
      try { return JSON.stringify(v, null, 2); } catch { return String(v); }
    }
    return String(v ?? '');
  }

  function labelsText(l: Record<string, string>) {
    return Object.entries(l).map(([k, v]) => `${k}=${v}`).join('\n');
  }

  function openNew() {
    editing = { isNew: true, key: prefix, value: coll?.value_type === 'json' ? '{\n  \n}' : '', ttl: '', ttlMode: 'default', labels: '', rev: 0, access: 'shared' };
  }
  function openItem(it: Item) {
    editing = { isNew: false, key: it.key, value: fmtValue(it.value), ttl: '', ttlMode: 'keep', labels: labelsText(it.labels), rev: it.rev, access: it.access ?? 'shared' };
  }

  function parseValue(s: string): unknown {
    if (coll?.value_type === 'json') {
      try { return JSON.parse(s); } catch { throw new Error('Value is not valid JSON'); }
    }
    return s;
  }

  function parseLabels(s: string): Record<string, string> {
    const out: Record<string, string> = {};
    for (const line of s.split('\n').map((l) => l.trim()).filter(Boolean)) {
      const i = line.indexOf('=');
      if (i <= 0) throw new Error(`Label "${line}" must be key=value`);
      out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
    }
    return out;
  }

  async function saveItem(e: Event) {
    e.preventDefault();
    if (!editing) return;
    const ed = editing;
    try {
      const body: Record<string, unknown> = { value: parseValue(ed.value), labels: parseLabels(ed.labels) };
      const cur = items.find((i) => i.key === ed.key);
      if (ed.isNew ? ed.access === 'private' : ed.access !== (cur?.access ?? 'shared')) body.access = ed.access;
      if (ed.ttlMode === 'set') body.ttl = ed.ttl;
      else if (ed.ttlMode === 'none') body.ttl = null;
      const path = `${kvBase}/${enc(ed.key)}`;
      if (ed.isNew) {
        await api.put(path, body, { headers: { 'If-None-Match': '*' } });
        toast(`Created ${ed.key}`);
      } else {
        // PATCH keeps the current expiry unless a new TTL is given.
        await api.patch(path, body, { headers: { 'If-Match': `"${ed.rev}"` } });
        toast(`Saved ${ed.key}`);
      }
      editing = null;
      await load();
      loadColl();
    } catch (err) {
      if (err instanceof ApiError && err.status === 412) {
        toast(ed.isNew ? 'That key already exists' : 'Someone changed this key since you opened it', 'err', { label: 'Reload', fn: () => load() });
      } else toastError(err);
    }
  }

  async function deleteItem(it: Item) {
    try {
      await api.del(`${kvBase}/${enc(it.key)}`, { headers: { 'If-Match': `"${it.rev}"` } });
      editing = null;
      items = items.filter((x) => x.key !== it.key);
      loadColl();
      toast(`Deleted ${it.key}`, 'ok', {
        label: 'Undo',
        fn: async () => {
          const body: Record<string, unknown> = { value: it.value, labels: it.labels, access: it.access };
          if (it.expires_at !== null) {
            const secs = Math.floor((it.expires_at - Date.now()) / 1000);
            if (secs <= 0) return toast('The key would already have expired', 'info');
            body.ttl = secs;
          }
          try {
            await api.put(`${kvBase}/${enc(it.key)}`, body, { headers: { 'If-None-Match': '*' } });
            toast(`Restored ${it.key}`);
            load();
            loadColl();
          } catch (e) { toastError(e); }
        },
      });
    } catch (e) {
      toastError(e);
    }
  }

  function openSettings() {
    if (!coll) return;
    sf = { description: coll.description, default_ttl: coll.default_ttl, max_ttl: coll.max_ttl, audit_reads: coll.audit_reads,
      rls: { read: coll.rls?.read ?? '', create: coll.rls?.create ?? '', write: coll.rls?.write ?? '', delete: coll.rls?.delete ?? '' } };
    rtResult = null;
    settingsOpen = true;
  }

  async function saveSettings(e: Event) {
    e.preventDefault();
    try {
      const body: Record<string, unknown> = { description: sf.description, audit_reads: sf.audit_reads, rls: sf.rls };
      if (coll?.mode !== 'persistent') { body.default_ttl = sf.default_ttl || '0'; body.max_ttl = sf.max_ttl || '0'; }
      coll = await api.patch<Collection>(`${base}/collections/${enc(name)}`, body);
      settingsOpen = false;
      toast('Collection updated');
    } catch (err) {
      toastError(err);
    }
  }

  async function testPolicy() {
    try {
      const labels = Object.fromEntries(rt.labels.split('\n').map((l) => l.split('=')).filter((p) => p.length === 2 && p[0].trim()).map(([k, v]) => [k.trim(), v.trim()]));
      rtResult = await api.post(`${base}/collections/${enc(name)}/rls/test`, { policy: sf.rls, action: rt.action, principal: rt.principal, key: rt.key, labels });
    } catch (err) {
      toastError(err);
    }
  }

  async function deleteColl() {
    const ok = await ask({ title: `Delete collection ${name}?`, message: `All ${coll?.keys ?? 0} keys in ${env} are removed. Type the name to confirm.`, danger: true, confirm: 'Delete collection', input: { label: 'Collection name', match: name } });
    if (ok === null) return;
    try {
      await api.del(`${base}/collections/${enc(name)}?confirm=${enc(name)}`);
      toast(`Deleted ${name}`);
      loadEnvs();
      navigate('/collections');
    } catch (e) {
      toastError(e);
    }
  }

  const ttlClass = (ms: number | null) => (ms === null ? '' : ms - now < 60_000 ? 'err' : ms - now < 3_600_000 ? 'warn' : '');
  const curl = $derived(`curl -X PUT -H "Authorization: Bearer $CECI_TOKEN" \\\n  -d '{"value": {"on": true}${coll?.mode === 'expiring' ? ', "ttl": "1h"' : ''}}' \\\n  ${location.origin}${kvBase}/my-key`);
</script>

<div class="page wide">
  <div class="page-head">
    <a class="btn ghost icon" href="/collections" use:link aria-label="Back"><Icon name="back" /></a>
    <EnvTag name={env} />
    <h1 class="mono">{name}</h1>
    {#if coll}
      <span class="badge {coll.mode === 'expiring' ? 'warn' : coll.mode === 'mixed' ? 'info' : ''}">{coll.mode}{coll.mode !== 'persistent' && coll.default_ttl !== '0' ? ` · ttl ${coll.default_ttl}` : ''}{coll.max_ttl !== '0' ? ` · max ${coll.max_ttl}` : ''}</span>
      <span class="badge">{coll.value_type}</span>
      {#if coll.encrypted}<span class="badge ok"><Icon name="lock" size={11} /> encrypted</span>{/if}
      {#if coll.rls}<span class="badge info" title="Row-level security is on">row-level security</span>{/if}
      <span class="faint small">{coll.keys.toLocaleString()} live keys</span>
    {/if}
    <div class="right row">
      {#if can('admin')}<button class="btn" onclick={openSettings}><Icon name="cog" /> Settings</button>{/if}
      {#if writable}<button class="btn primary" onclick={openNew}><Icon name="plus" /> New key</button>{/if}
    </div>
  </div>
  {#if coll?.description}<p class="muted" style="margin:-8px 0 14px">{coll.description}</p>{/if}

  <div class="row wrap" style="margin-bottom:12px">
    <div class="row searchbox">
      <Icon name="search" size={14} />
      <input placeholder="Key prefix…" bind:value={prefix} onkeydown={(e) => e.key === 'Enter' && load()} oninput={() => load()} />
    </div>
    <input class="input" style="width:220px" placeholder="Labels: team=web env=eu" bind:value={labelFilter} onchange={() => load()} />
    <button class="btn" onclick={() => load()} disabled={loading}><span class:spin={loading} style="display:inline-flex"><Icon name="refresh" size={14} /></span> Refresh</button>
    <label class="check right" title={live ? 'Connected: changes appear as they happen' : 'Reconnecting…'}><Switch size="sm" label="Live updates" checked={auto} onchange={(on) => (auto = on)} /> Live <span class="dot" style="background:{live && auto ? 'var(--ok, #22c55e)' : 'var(--text-3)'}"></span></label>
  </div>

  <div class="card flush" style="overflow:auto">
    <table class="t">
      <thead>
        <tr><th>Key</th><th>Value</th><th>Labels</th><th>Expires in</th><th>Rev</th><th>Updated</th><th></th></tr>
      </thead>
      <tbody>
        {#each visible as it (it.key)}
          <tr class="click" onclick={() => openItem(it)} class:sel={editing?.key === it.key}>
            <td class="mono nowrap"><b>{it.key}</b>{#if it.access === 'private'} <span class="badge" title="Private: only {it.owner || 'its owner'} and admins can see or change it"><Icon name="lock" size={11} /> private</span>{/if}</td>
            <td class="mono faint ellipsis" style="max-width:380px">{preview(it.value)}</td>
            <td>
              <div class="row wrap" style="gap:4px">
                {#each Object.entries(it.labels) as [k, v]}<span class="badge">{k}={v}</span>{/each}
              </div>
            </td>
            <td class="nowrap"><span class="badge {ttlClass(it.expires_at)}" title={it.expires_at ? stamp(it.expires_at) : 'never expires'}>
              {#if it.expires_at}<Icon name="clock" size={11} />{/if}{remaining(it.expires_at, now)}</span></td>
            <td class="faint mono">{it.rev}</td>
            <td class="faint small nowrap" title={stamp(it.updated_at)}>{ago(it.updated_at, now)} {#if it.owner}· {it.owner}{/if}</td>
            <td style="text-align:right">
              {#if writable}<button class="btn ghost icon sm" onclick={(e) => { e.stopPropagation(); deleteItem(it); }} title="Delete"><Icon name="trash" size={14} /></button>{/if}
            </td>
          </tr>
        {:else}
          <tr><td colspan="7">
            <div class="empty">
              <div class="big">{prefix || labelFilter ? 'No matching keys' : 'This collection is empty'}</div>
              {#if !prefix && !labelFilter}Add a key here or write one over the API:<pre class="code-block" style="text-align:left;margin:12px auto 0;max-width:640px">{curl}</pre>{/if}
            </div>
          </td></tr>
        {/each}
      </tbody>
    </table>
  </div>
  {#if cursor}<div style="text-align:center;margin-top:12px"><button class="btn" onclick={() => load(true)}>Load more</button></div>{/if}
</div>

{#if editing}
  {@const ed = editing}
  <div class="drawer">
    <form class="col" onsubmit={saveItem} style="height:100%">
      <div class="row">
        <h2 style="margin:0">{ed.isNew ? 'New key' : 'Edit key'}</h2>
        <button type="button" class="btn ghost icon sm right" onclick={() => (editing = null)} aria-label="Close"><Icon name="x" /></button>
      </div>
      <label class="field">Key
        <input class="input mono" bind:value={ed.key} required readonly={!ed.isNew} />
      </label>
      <label class="field grow">Value <span class="hint">{coll?.value_type === 'json' ? 'JSON' : coll?.value_type === 'bytes' ? 'base64' : 'text'}</span>
        <textarea class="input grow" style="min-height:200px" bind:value={ed.value} readonly={!writable} spellcheck="false"></textarea>
      </label>
      {#if coll && coll.mode !== 'persistent'}
        <div class="field">
          <span>Expiry</span>
          <div class="seg">
            {#if !ed.isNew}<button type="button" class:on={ed.ttlMode === 'keep'} onclick={() => (ed.ttlMode = 'keep')}>keep</button>{/if}
            {#if ed.isNew}<button type="button" class:on={ed.ttlMode === 'default'} onclick={() => (ed.ttlMode = 'default')}>default ({coll.default_ttl === '0' ? 'none' : coll.default_ttl})</button>{/if}
            <button type="button" class:on={ed.ttlMode === 'set'} onclick={() => (ed.ttlMode = 'set')}>set TTL</button>
            {#if coll.mode === 'mixed'}<button type="button" class:on={ed.ttlMode === 'none'} onclick={() => (ed.ttlMode = 'none')}>never</button>{/if}
          </div>
          {#if ed.ttlMode === 'set'}<input class="input" bind:value={ed.ttl} placeholder="e.g. 30m, 12h, 7d" required />{/if}
          {#if ed.ttlMode === 'keep'}{@const it = items.find((i) => i.key === ed.key)}<span class="hint">Currently expires in {remaining(it?.expires_at ?? null, now)}</span>{/if}
        </div>
      {/if}
      <label class="field">Access <span class="hint">private: only the key's owner and admins can see or change it</span>
        <select class="input" bind:value={ed.access} disabled={!writable}>
          <option value="shared">shared: everyone with access to this collection</option>
          <option value="private">private: owner and admins only</option>
        </select>
      </label>
      <label class="field">Labels <span class="hint">one key=value per line; filterable</span>
        <textarea class="input" rows="3" bind:value={ed.labels} readonly={!writable} placeholder="team=web"></textarea>
      </label>
      {#if !ed.isNew}
        <div class="row faint small">
          <span>rev {ed.rev}</span>
          <button type="button" class="btn ghost sm right" onclick={async () => toast((await copy(ed.value)) ? 'Value copied' : 'Copy failed', 'info')}><Icon name="copy" size={13} /> Copy value</button>
        </div>
      {/if}
      {#if writable}
        <div class="row" style="margin-top:auto">
          {#if !ed.isNew}
            {@const it = items.find((i) => i.key === ed.key)}
            {#if it}<button type="button" class="btn danger" onclick={() => deleteItem(it)}><Icon name="trash" /> Delete</button>{/if}
          {/if}
          <button type="button" class="btn right" onclick={() => (editing = null)}>Cancel</button>
          <button class="btn primary">{ed.isNew ? 'Create' : 'Save'}</button>
        </div>
      {/if}
    </form>
  </div>
{/if}

{#if settingsOpen && coll}
  <Modal title="Collection settings" onclose={() => (settingsOpen = false)} width={680}>
    <form id="collset" class="form-grid" onsubmit={saveSettings}>
      <label class="field full">Description <input class="input" bind:value={sf.description} /></label>
      {#if coll.mode !== 'persistent'}
        <label class="field">Default TTL <input class="input" bind:value={sf.default_ttl} /></label>
        <label class="field">Max TTL <input class="input" bind:value={sf.max_ttl} placeholder="0 = no limit" /></label>
      {/if}
      <label class="field full">Audit reads
        <select class="input" bind:value={sf.audit_reads}>
          <option value="">Use global setting</option>
          <option value="sampled">Sampled</option>
          <option value="all">Every read</option>
          <option value="none">Don't log reads</option>
        </select>
        <span class="hint">Writes are always logged. Mode, value type and encryption are fixed at creation.</span>
      </label>
      <div class="field full">
        <b>Row-level security</b>
        <span class="hint">Optional CEL expressions, checked per key on top of roles. Empty = allowed. Errors deny.
          Variables: <code>principal</code> {'{'}id, name, kind, groups, roles, admin{'}'}, <code>row</code> {'{'}key, owner, owner_name, labels, access, created_at, updated_at, expires_at{'}'},
          <code>request</code> {'{'}ip, project, env, collection, action, labels{'}'}, <code>now</code> (ms).</span>
      </div>
      {#each [['read', 'Read (get, list)', 'row.owner == principal.id || "ops" in principal.groups'], ['create', 'Create (new keys)', '"team" in request.labels'], ['write', 'Write (update, incr)', 'row.owner == principal.id'], ['delete', 'Delete', 'principal.admin']] as [act, label, ph]}
        <label class="field full">{label}
          <input class="input mono" bind:value={sf.rls[act as 'read' | 'create' | 'write' | 'delete']} placeholder={ph} />
        </label>
      {/each}
      <div class="field full">
        <span class="hint">Try the policy above (unsaved) for a principal and a key:</span>
        <div class="row wrap">
          <select class="input" style="width:auto" bind:value={rt.action}>
            <option>read</option><option>create</option><option>write</option><option>delete</option>
          </select>
          <input class="input" style="width:140px" bind:value={rt.principal} placeholder="principal (you)" />
          <input class="input mono" style="width:140px" bind:value={rt.key} placeholder="key" />
          <button type="button" class="btn sm" onclick={testPolicy} disabled={!rt.key}>Test</button>
        </div>
        {#if rt.action === 'create' || rt.action === 'write'}
          <textarea class="input mono" rows="2" bind:value={rt.labels} placeholder="labels sent, one key=value per line"></textarea>
        {/if}
        {#if rtResult}
          <p class="small">
            <span class="badge {rtResult.allowed ? 'ok' : 'err'}">{rtResult.allowed ? 'allowed' : 'denied'}</span>
            for <b>{rtResult.principal ?? rt.principal}</b>{rtResult.row_exists ? '' : ' (key does not exist)'}
            {#if rtResult.error}<br /><span class="mono">{rtResult.error}</span>{/if}
            {#if rtResult.note}<br /><span class="faint">{rtResult.note}</span>{/if}
          </p>
        {/if}
      </div>
    </form>
    <hr />
    <button class="btn danger" onclick={deleteColl}><Icon name="trash" /> Delete collection…</button>
    {#snippet footer()}
      <button class="btn" onclick={() => (settingsOpen = false)}>Cancel</button>
      <button class="btn primary" form="collset">Save</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .wide { max-width: 1600px; }
  .searchbox { height: 32px; padding: 0 10px; border: 1px solid var(--line); border-radius: var(--radius); background: var(--bg); color: var(--text-3); }
  .searchbox input { border: 0; outline: 0; background: transparent; color: var(--text); font: inherit; width: 220px; }
  .drawer {
    position: fixed; top: 0; right: 0; bottom: 0; width: min(460px, 100vw); background: var(--bg-2); border-left: 1px solid var(--line);
    box-shadow: var(--shadow); padding: 18px; z-index: 40; animation: slide .15s ease-out; overflow: auto;
  }
  @keyframes slide { from { transform: translateX(30px); opacity: 0; } to { transform: none; opacity: 1; } }
</style>
