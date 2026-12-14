<script lang="ts">
  import { onMount } from 'svelte';
  import { api, scoped, type ConfigFile } from '../lib/api';
  import { link, navigate, query, setQuery } from '../lib/router.svelte';
  import { can, envs, toastError } from '../lib/state.svelte';
  import { ago, bytes, formats, guessFormat } from '../lib/util';
  import Icon from '../lib/components/Icon.svelte';
  import EnvTag from '../lib/components/EnvTag.svelte';
  import Modal from '../lib/components/Modal.svelte';

  let list = $state<ConfigFile[]>([]);
  let loaded = $state(false);
  let filter = $state('');
  let creating = $state(false);
  let nf = $state({ name: '', env: '', format: 'dotenv' });

  // Live: reload when a config in this project changes (never sent: content).
  onMount(() => {
    let es: EventSource | null = null;
    let pending: ReturnType<typeof setTimeout> | null = null;
    const connect = () => {
      es?.close();
      es = new EventSource(scoped('/v1/events'));
      es.addEventListener('config', () => {
        if (pending) clearTimeout(pending);
        pending = setTimeout(async () => { list = await api.get<ConfigFile[]>('/v1/configs').catch(() => list); }, 250);
      });
      es.addEventListener('reconnect', () => setTimeout(connect, 500));
    };
    connect();
    return () => { es?.close(); if (pending) clearTimeout(pending); };
  });

  onMount(async () => {
    // ?new=1[&env=dev] comes from the project page's "Add config" buttons.
    const q = query();
    if (q.has('new') && can('write')) {
      openNew(q.get('env') || envs.list[0]?.name || '');
      setQuery({ new: null, env: null });
    }
    try {
      list = await api.get<ConfigFile[]>('/v1/configs');
    } catch (e) {
      toastError(e);
    } finally {
      loaded = true;
    }
  });

  // Matrix: one row per config name, one column per environment.
  const rows = $derived.by(() => {
    const m = new Map<string, Record<string, ConfigFile>>();
    for (const c of list) {
      if (filter && !c.name.toLowerCase().includes(filter.toLowerCase())) continue;
      if (!m.has(c.name)) m.set(c.name, {});
      m.get(c.name)![c.env] = c;
    }
    return [...m.entries()].sort((a, b) => a[0].localeCompare(b[0]));
  });

  function openNew(env = envs.list[0]?.name ?? '', name = '') {
    nf = { name, env, format: name ? guessFormat(name) : 'dotenv' };
    creating = true;
  }

  function create(e: Event) {
    e.preventDefault();
    if (!nf.env) nf.env = envs.list[0]?.name ?? '';
    if (!nf.env) return;
    creating = false;
    navigate(`/configs/${nf.env}/${encodeURIComponent(nf.name)}?new=1&format=${nf.format}`);
  }

  const href = (env: string, name: string) => `/configs/${env}/${encodeURIComponent(name)}`;
</script>

<div class="page">
  <div class="page-head">
    <h1>Config files</h1>
    <span class="sub">Settings your apps read (.env, JSON, YAML…). Each row is a file, each column an environment.</span>
    <div class="right row">
      <input class="input" placeholder="Filter…" bind:value={filter} style="width:200px" />
      {#if can('write')}<button class="btn primary" onclick={() => openNew()}><Icon name="plus" /> New config</button>{/if}
    </div>
  </div>

  <div class="card flush" style="overflow-x:auto">
    <table class="t">
      <thead>
        <tr>
          <th>Config</th>
          {#each envs.list as e}<th><EnvTag name={e.name} /></th>{/each}
          <th></th>
        </tr>
      </thead>
      <tbody>
        {#each rows as [name, byEnv] (name)}
          <tr>
            <td class="nowrap"><Icon name="file" size={14} /> <b class="mono">{name}</b></td>
            {#each envs.list as e}
              {@const c = byEnv[e.name]}
              <td>
                {#if c}
                  <a class="cell" href={href(e.name, name)} use:link>
                    <span class="badge accent">v{c.head_version}</span>
                    {#if c.interpolate}<span class="badge" title={'Renders ${kv:…} references'}>kv</span>{/if}
                    <span class="faint small">{c.format} · {bytes(c.size)} · {ago(c.updated_at)}</span>
                  </a>
                {:else if can('write')}
                  <button class="btn ghost sm missing" onclick={() => openNew(e.name, name)} title="Create in {e.name}">
                    <Icon name="plus" size={13} /> add
                  </button>
                {:else}
                  <span class="faint">—</span>
                {/if}
              </td>
            {/each}
            <td class="nowrap" style="text-align:right">
              <a class="btn sm" href="/compare?name={encodeURIComponent(name)}" use:link><Icon name="columns" size={14} /> Compare</a>
            </td>
          </tr>
        {:else}
          <tr>
            <td colspan={envs.list.length + 2}>
              {#if loaded}
                <div class="empty">
                  <div class="big">No config files yet</div>
                  Store <code>.env</code>, JSON, YAML or TOML per environment, then compare them side by side.
                  {#if can('write')}<div style="margin-top:12px"><button class="btn primary" onclick={() => openNew()}><Icon name="plus" /> New config</button></div>{/if}
                </div>
              {/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
</div>

{#if creating}
  <Modal title="New config file" onclose={() => (creating = false)}>
    <form id="newcfg" class="form-grid" onsubmit={create}>
      <label class="field full">File name
        <input class="input mono" bind:value={nf.name} placeholder="api.env" required pattern="[A-Za-z0-9._\-]+"
          oninput={() => (nf.format = guessFormat(nf.name))} />
      </label>
      <label class="field">Environment
        <select class="input" bind:value={nf.env}>{#each envs.list as e}<option>{e.name}</option>{/each}</select>
      </label>
      <label class="field">Format
        <select class="input" bind:value={nf.format}>{#each formats as f}<option>{f}</option>{/each}</select>
      </label>
    </form>
    {#snippet footer()}
      <button class="btn" onclick={() => (creating = false)}>Cancel</button>
      <button class="btn primary" form="newcfg">Open editor</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .cell { display: inline-flex; align-items: center; gap: 8px; color: var(--text); padding: 2px 6px; margin: -2px -6px; border-radius: 6px; }
  .cell:hover { background: var(--bg-hover); text-decoration: none; }
  .missing { color: var(--text-3); border: 1px dashed var(--line); }
</style>
