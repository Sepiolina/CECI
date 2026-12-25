<script lang="ts">
  import { onMount } from 'svelte';
  import { api, enc, type ConfigFile } from '../lib/api';
  import { createMerge } from '../lib/cm';
  import { link, query, setQuery } from '../lib/router.svelte';
  import { can, envs, toast, toastError, ui } from '../lib/state.svelte';
  import Icon from '../lib/components/Icon.svelte';
  import EnvTag from '../lib/components/EnvTag.svelte';

  type Cell = { present: boolean; value?: string; hash?: string };
  type Row = { key: string; secret: boolean; status: 'same' | 'differs' | 'missing'; values: Record<string, Cell> };
  type CmpEnv = { env: string; exists: boolean; format?: string; version?: number; error?: string };

  const qs = query();
  let all = $state<ConfigFile[]>([]);
  let name = $state(qs.get('name') ?? '');
  let selected = $state<string[]>(qs.get('envs')?.split(',').filter(Boolean) ?? []);
  let mode = $state<'keys' | 'text'>((qs.get('mode') as 'keys' | 'text') ?? 'keys');
  let onlyDiff = $state(qs.get('diff') === '1');
  let search = $state('');
  let result = $state<{ envs: CmpEnv[]; rows: Row[] } | null>(null);
  let revealed = $state<Record<string, string>>({});
  let left = $state(qs.get('left') ?? '');
  let right = $state(qs.get('right') ?? '');
  let mergeEl: HTMLDivElement | undefined = $state();

  const names = $derived([...new Set(all.map((c) => c.name))].sort());
  const envsWith = $derived(all.filter((c) => c.name === name).map((c) => c.env));

  onMount(async () => {
    try {
      all = await api.get<ConfigFile[]>('/v1/configs');
      if (!name && names.length) name = names[0];
    } catch (e) {
      toastError(e);
    }
  });

  // Default env selection: every env that has this config.
  // Only write when there is something to select, so the effect cannot re-trigger itself
  // (e.g. while the environment list is still loading).
  $effect(() => {
    if (!name || !all.length || selected.length) return;
    const pick = envs.list.map((e) => e.name).filter((e) => envsWith.includes(e));
    if (pick.length) selected = pick;
  });

  $effect(() => {
    setQuery({ name, envs: selected.join(','), mode, diff: onlyDiff ? '1' : null, left: left || null, right: right || null });
  });

  async function loadKeys() {
    if (!name || selected.length === 0) {
      result = null;
      return;
    }
    try {
      result = await api.get(`/v1/compare?name=${enc(name)}&envs=${selected.map(enc).join(',')}`);
      revealed = {};
    } catch (e) {
      toastError(e);
    }
  }
  $effect(() => {
    name;
    selected;
    loadKeys();
  });

  function toggle(env: string) {
    selected = selected.includes(env) ? selected.filter((e) => e !== env) : envs.list.map((e) => e.name).filter((e) => e === env || selected.includes(e));
  }

  const cols = $derived(result?.envs ?? []);
  const rows = $derived(
    (result?.rows ?? []).filter(
      (r) => (!onlyDiff || r.status !== 'same') && (!search || r.key.toLowerCase().includes(search.toLowerCase())),
    ),
  );
  const counts = $derived({
    differs: result?.rows.filter((r) => r.status === 'differs').length ?? 0,
    missing: result?.rows.filter((r) => r.status === 'missing').length ?? 0,
    same: result?.rows.filter((r) => r.status === 'same').length ?? 0,
  });

  async function reveal(env: string, key: string) {
    const id = env + '\u0000' + key;
    if (id in revealed) {
      const { [id]: _, ...rest } = revealed;
      revealed = rest;
      return;
    }
    try {
      const r = await api.get<{ value: string }>(`/v1/envs/${enc(env)}/configs/${enc(name)}/reveal?key=${enc(key)}`);
      revealed = { ...revealed, [id]: r.value };
    } catch (e) {
      toastError(e);
    }
  }

  // Text mode: pick two environments for the merge view.
  $effect(() => {
    if (mode !== 'text') return;
    const present = cols.filter((c) => c.exists).map((c) => c.env);
    if (!present.includes(left)) left = present[0] ?? '';
    if (!present.includes(right) || right === left) right = present.find((e) => e !== left) ?? '';
  });

  $effect(() => {
    if (mode !== 'text' || !mergeEl || !left || !right) return;
    const el = mergeEl;
    const fmt = cols.find((c) => c.env === left)?.format ?? 'text';
    let handle: { destroy: () => void } | null = null;
    let cancelled = false;
    Promise.all([
      api.get<{ content: string }>(`/v1/envs/${enc(left)}/configs/${enc(name)}?meta=1`),
      api.get<{ content: string }>(`/v1/envs/${enc(right)}/configs/${enc(name)}?meta=1`),
    ]).then(async ([a, b]) => {
      if (cancelled) return;
      handle = await createMerge(el, { a: a.content, b: b.content, format: fmt, dark: ui.theme === 'dark' });
      if (cancelled) handle.destroy();
    }, toastError);
    return () => {
      cancelled = true;
      handle?.destroy();
      el.replaceChildren();
    };
  });
</script>

<div class="page wide">
  <div class="page-head">
    <h1>Compare</h1>
    <select class="input mono" aria-label="Config file" bind:value={name} onchange={() => (selected = [])}>
      {#each names as n}<option>{n}</option>{/each}
    </select>
    <div class="seg">
      <button class:on={mode === 'keys'} onclick={() => (mode = 'keys')}>Keys</button>
      <button class:on={mode === 'text'} onclick={() => (mode = 'text')} disabled={!can('reveal')}>Text</button>
    </div>
    {#if name}<a class="btn right" href="/configs" use:link><Icon name="file" /> All configs</a>{/if}
  </div>

  {#if names.length === 0}
    <div class="card empty"><div class="big">Nothing to compare yet</div>Create the same config file in two environments first. <a href="/configs" use:link>Go to configs</a></div>
  {:else}
    <div class="row wrap" style="margin-bottom:14px">
      {#each envs.list as e}
        <button class="chip" class:on={selected.includes(e.name)} onclick={() => toggle(e.name)} disabled={!envsWith.includes(e.name)}
          title={envsWith.includes(e.name) ? '' : `${name} does not exist in ${e.name}`}>
          <span class="dot" style="background:{e.color || 'var(--text-3)'}"></span>{e.name}
          {#if !envsWith.includes(e.name)}<span class="faint">(none)</span>{/if}
        </button>
      {/each}
      {#if mode === 'keys'}
        <span class="right row wrap">
          <span class="badge warn">{counts.differs} differ</span>
          <span class="badge err">{counts.missing} missing</span>
          <span class="badge">{counts.same} same</span>
          <label class="check"><input type="checkbox" bind:checked={onlyDiff} /> Only differences</label>
          <input class="input" placeholder="Filter keys…" aria-label="Filter keys" bind:value={search} style="width:180px" />
        </span>
      {/if}
    </div>

    {#if mode === 'keys'}
      <div class="card flush" style="overflow:auto;max-height:calc(100vh - 210px)">
        <table class="t matrix">
          <thead>
            <tr>
              <th style="width:22%;min-width:150px">Key</th>
              {#each cols as c}
                <th>
                  <div class="row">
                    <EnvTag name={c.env} />
                    {#if c.exists}<a class="faint small" href="/configs/{c.env}/{enc(name)}" use:link>v{c.version}</a>{:else}<span class="faint small">{c.error ?? 'missing'}</span>{/if}
                  </div>
                </th>
              {/each}
            </tr>
          </thead>
          <tbody>
            {#each rows as r (r.key)}
              <tr class="st-{r.status}">
                <td class="mono key">
                  <span class="marker"></span>{r.key}
                  {#if r.secret}<span title="masked"><Icon name="lock" size={11} /></span>{/if}
                </td>
                {#each cols as c}
                  {@const cell = r.values[c.env]}
                  <td class="mono val">
                    {#if !c.exists}
                      <span class="faint">—</span>
                    {:else if !cell?.present}
                      <span class="badge err">missing</span>
                    {:else if r.secret}
                      {@const id = c.env + '\u0000' + r.key}
                      <span class="row" style="gap:6px">
                        {#if id in revealed}<span class="reveal">{revealed[id]}</span>{:else}<span class="faint">••••••</span>{/if}
                        <span class="faint small" title="Equal marks mean equal values. They change each time you compare">#{cell.hash}</span>
                        {#if can('reveal')}
                          <button class="btn ghost icon sm" onclick={() => reveal(c.env, r.key)} title={id in revealed ? 'Hide' : 'Reveal (audited)'}>
                            <Icon name={id in revealed ? 'eyeoff' : 'eye'} size={13} />
                          </button>
                        {/if}
                      </span>
                    {:else}
                      <span class="v">{cell.value}</span>
                    {/if}
                  </td>
                {/each}
              </tr>
            {:else}
              <tr><td colspan={cols.length + 1} class="faint" style="padding:20px">{result ? 'No keys match.' : 'Pick environments to compare.'}</td></tr>
            {/each}
          </tbody>
        </table>
      </div>
      <p class="faint small">Secret values are never sent to the browser unless you reveal them; every reveal is written to the audit log. The <code>#mark</code> tells you whether masked values match.</p>
    {:else}
      <div class="row" style="margin-bottom:10px">
        <select class="input" aria-label="Left side" bind:value={left}>{#each cols.filter((c) => c.exists) as c}<option>{c.env}</option>{/each}</select>
        <Icon name="columns" />
        <select class="input" aria-label="Right side" bind:value={right}>{#each cols.filter((c) => c.exists && c.env !== left) as c}<option>{c.env}</option>{/each}</select>
        <span class="faint small">Opening the text view reveals both files (audited).</span>
      </div>
      {#if left && right}
        <div class="merge" bind:this={mergeEl}></div>
      {:else}
        <div class="card empty">Select at least two environments that have <code>{name}</code>.</div>
      {/if}
    {/if}
  {/if}
</div>

<style>
  .wide { max-width: 1700px; }
  .matrix td { vertical-align: top; }
  .matrix th a, .matrix th span.faint { text-transform: none; }
  .key { position: relative; padding-left: 16px !important; white-space: nowrap; }
  .marker { position: absolute; left: 0; top: 0; bottom: 0; width: 3px; }
  .st-differs .marker { background: var(--warn); }
  .st-missing .marker { background: var(--err); }
  .st-differs td.val { background: color-mix(in srgb, var(--warn) 5%, transparent); }
  .st-missing td.val { background: color-mix(in srgb, var(--err) 4%, transparent); }
  .val .v, .reveal { word-break: break-all; }
  .reveal { color: var(--warn); }
  .merge { border: 1px solid var(--line); border-radius: 10px; overflow: auto; height: calc(100vh - 230px); background: var(--bg-2); }
</style>
