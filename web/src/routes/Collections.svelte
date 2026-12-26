<script lang="ts">
  import { onMount } from 'svelte';
  import { api, enc, type Collection } from '../lib/api';
  import { link, navigate } from '../lib/router.svelte';
  import { can, envs, loadEnvs, toast, toastError } from '../lib/state.svelte';
  import Icon from '../lib/components/Icon.svelte';
  import EnvTag from '../lib/components/EnvTag.svelte';
  import Modal from '../lib/components/Modal.svelte';

  let list = $state<Collection[]>([]);
  let loaded = $state(false);
  let creating = $state(false);
  let f = $state({ env: '', name: '', mode: 'persistent', default_ttl: '1h', max_ttl: '', value_type: 'json', encrypted: true, description: '' });

  let allowPlain = $state(false);

  onMount(async () => {
    api.get<{ kv_allow_unencrypted?: boolean }>('/v1/info').then((i) => (allowPlain = !!i.kv_allow_unencrypted), () => {});
    try {
      list = await api.get<Collection[]>('/v1/collections');
    } catch (e) {
      toastError(e);
    } finally {
      loaded = true;
    }
  });

  const grouped = $derived(envs.list.map((e) => ({ env: e, colls: list.filter((c) => c.env === e.name) })));

  function openNew(env?: string) {
    f = { env: env ?? envs.list[0]?.name ?? '', name: '', mode: 'persistent', default_ttl: '1h', max_ttl: '', value_type: 'json', encrypted: true, description: '' };
    creating = true;
  }

  async function create(e: Event) {
    e.preventDefault();
    const body: Record<string, unknown> = { name: f.name, mode: f.mode, value_type: f.value_type, encrypted: f.encrypted, description: f.description };
    if (f.mode !== 'persistent') {
      body.default_ttl = f.default_ttl || '0';
      body.max_ttl = f.max_ttl || '0';
    }
    try {
      await api.post(`/v1/envs/${enc(f.env)}/collections`, body);
      creating = false;
      toast(`Created ${f.name} in ${f.env}`);
      loadEnvs();
      navigate(`/collections/${f.env}/${enc(f.name)}`);
    } catch (err) {
      toastError(err);
    }
  }

  const modeInfo: Record<string, string> = {
    persistent: 'Keys never expire.',
    expiring: 'Every key expires; a TTL is required (default applies when omitted).',
    mixed: 'Keys may have a TTL or live forever.',
  };
</script>

<div class="page">
  <div class="page-head">
    <h1>Key-value data</h1>
    <span class="sub">Small pieces of data your apps read and write (feature flags, sessions, locks). Entries can expire on their own.</span>
    {#if can('admin')}<button class="btn primary right" onclick={() => openNew()}><Icon name="plus" /> New collection</button>{/if}
  </div>

  {#each grouped as g (g.env.id)}
    <section style="margin-bottom:22px">
      <div class="row" style="margin-bottom:8px">
        <EnvTag name={g.env.name} />
        <span class="faint small">{g.colls.length} collection{g.colls.length === 1 ? '' : 's'}</span>
        {#if can('admin')}<button class="btn ghost sm right" onclick={() => openNew(g.env.name)}><Icon name="plus" size={13} /> Add</button>{/if}
      </div>
      {#if g.colls.length}
        <div class="grid cols-3">
          {#each g.colls as c (c.id)}
            <a class="card coll" href="/collections/{c.env}/{enc(c.name)}" use:link>
              <div class="row">
                <Icon name="db" />
                <b class="mono grow ellipsis">{c.name}</b>
                <span class="num">{c.keys.toLocaleString()} <span class="faint small">key{c.keys === 1 ? '' : 's'}</span></span>
              </div>
              {#if c.description}<div class="muted small ellipsis">{c.description}</div>{/if}
              <div class="row wrap">
                <span class="badge {c.mode === 'expiring' ? 'warn' : c.mode === 'mixed' ? 'info' : ''}">
                  {#if c.mode !== 'persistent'}<Icon name="clock" size={11} />{/if}{c.mode}
                </span>
                {#if c.mode !== 'persistent' && c.default_ttl !== '0'}<span class="badge">ttl {c.default_ttl}</span>{/if}
                <span class="badge">{c.value_type}</span>
                {#if c.encrypted}<span class="badge ok"><Icon name="lock" size={11} /> encrypted</span>{/if}
              </div>
            </a>
          {/each}
        </div>
      {:else if loaded}
        <div class="card faint small" style="padding:12px 16px">No collections in {g.env.name}.</div>
      {/if}
    </section>
  {/each}
</div>

{#if creating}
  <Modal title="New collection" onclose={() => (creating = false)} width={560}>
    <form id="newcoll" class="form-grid" onsubmit={create}>
      <label class="field">Environment
        <select class="input" bind:value={f.env}>{#each envs.list as e}<option>{e.name}</option>{/each}</select>
      </label>
      <label class="field">Name
        <input class="input mono" bind:value={f.name} required pattern="[A-Za-z0-9][A-Za-z0-9_.\-]*" placeholder="feature-flags" />
      </label>
      <div class="field full">
        <span>Expiry</span>
        <div class="seg">
          {#each ['persistent', 'expiring', 'mixed'] as m}
            <button type="button" class:on={f.mode === m} onclick={() => (f.mode = m)}>{m}</button>
          {/each}
        </div>
        <span class="hint">{modeInfo[f.mode]}</span>
      </div>
      {#if f.mode !== 'persistent'}
        <label class="field">Default TTL
          <input class="input" bind:value={f.default_ttl} placeholder={f.mode === 'mixed' ? '0 = no expiry' : '1h'} required={f.mode === 'expiring'} />
          <span class="hint">e.g. 30s, 15m, 1h, 7d</span>
        </label>
        <label class="field">Max TTL
          <input class="input" bind:value={f.max_ttl} placeholder="no limit" />
          <span class="hint">Clients cannot set a longer TTL</span>
        </label>
      {/if}
      <label class="field">Value type
        <select class="input" bind:value={f.value_type}>
          <option value="json">JSON (validated)</option>
          <option value="string">string</option>
          <option value="bytes">bytes (base64 over the API)</option>
        </select>
      </label>
      <label class="field">At rest
        {#if allowPlain}
          <label class="check" style="height:32px"><input type="checkbox" bind:checked={f.encrypted} /> Encrypt values</label>
        {:else}
          <span class="hint" style="height:32px;display:flex;align-items:center"><Icon name="lock" size={12} />&nbsp;AES-256-GCM, always</span>
        {/if}
      </label>
      <label class="field full">Description
        <input class="input" bind:value={f.description} placeholder="optional" />
      </label>
    </form>
    {#snippet footer()}
      <button class="btn" onclick={() => (creating = false)}>Cancel</button>
      <button class="btn primary" form="newcoll">Create</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .coll { display: flex; flex-direction: column; gap: 8px; color: var(--text); transition: border-color .12s; }
  .coll:hover { text-decoration: none; border-color: var(--accent); }
  .num { font-weight: 600; font-variant-numeric: tabular-nums; }
</style>
