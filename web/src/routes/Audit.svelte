<script lang="ts">
  import { onMount } from 'svelte';
  import { api, q, type AuditEvent } from '../lib/api';
  import { link, query, setQuery } from '../lib/router.svelte';
  import { can, projects, toast, toastError } from '../lib/state.svelte';
  import { ago, stamp } from '../lib/util';
  import Icon from '../lib/components/Icon.svelte';
  import Switch from '../lib/components/Switch.svelte';
  import EnvTag from '../lib/components/EnvTag.svelte';

  const qs = query();
  let f = $state({
    class: qs.get('class') ?? '',
    outcome: qs.get('outcome') ?? '',
    action: qs.get('action') ?? '',
    actor: qs.get('actor') ?? '',
    env: qs.get('env') ?? '',
    resource: qs.get('resource') ?? '',
    request_id: qs.get('request_id') ?? '',
  });
  let items = $state<AuditEvent[]>([]);
  let more = $state(false);
  let open = $state<number | null>(null);
  let verify = $state<{ ok: boolean; chains: Record<string, { ok: boolean; rows: number; broken_at?: number; error?: string }> } | null>(null);
  let live = $state(true);

  let asked = 0;
  async function load(append = false) {
    const mine = ++asked;
    try {
      const before = append && items.length ? items[items.length - 1].id : undefined;
      const r = await api.get<{ items: AuditEvent[] }>('/v1/audit' + q({ ...f, before, limit: 100 }));
      if (mine !== asked) return; // the filters changed meanwhile
      items = append ? [...items, ...r.items] : r.items;
      more = r.items.length === 100;
    } catch (e) {
      toastError(e);
    }
  }

  $effect(() => {
    const now = { ...f };
    const t = setTimeout(() => {
      setQuery(now);
      load();
    }, 150); // one request per word typed, not per letter
    return () => clearTimeout(t);
  });

  onMount(() => {
    const t = setInterval(() => live && !open && !document.hidden && items.length < 101 && load(), 8000);
    return () => clearInterval(t);
  });

  async function runVerify() {
    try {
      verify = await api.get('/v1/audit/verify');
      toast(verify!.ok ? 'Audit chains verified: no tampering detected' : 'Audit chain verification FAILED', verify!.ok ? 'ok' : 'err');
    } catch (e) {
      toastError(e);
    }
  }

  const outcomeClass = (o: string) => (o === 'allow' ? 'ok' : o === 'deny' ? 'err' : 'warn');
  const reset = () => (f = { class: '', outcome: '', action: '', actor: '', env: '', resource: '', request_id: '' });
  const filtered = $derived(Object.values(f).some(Boolean));
</script>

<div class="page wide">
  <div class="page-head">
    <h1>Audit log</h1>
    <span class="sub">Append-only and hash-chained. Writes, sign-ins, denials and reveals are always kept; service reads are sampled.</span>
    <div class="right row wrap">
      <label class="check"><Switch size="sm" label="Live updates" checked={live} onchange={(on) => (live = on)} /> Live</label>
      <button class="btn" onclick={runVerify}><Icon name="shield" /> Verify chain</button>
      {#if can('admin')}<a class="btn" href="/settings/audit" use:link><Icon name="cog" /> Retention</a>{/if}
    </div>
  </div>

  {#if verify}
    <div class="card verify {verify.ok ? 'good' : 'bad'}">
      <Icon name={verify.ok ? 'check' : 'alert'} />
      {#each Object.entries(verify.chains) as [cls, c]}
        <span><b>{cls}</b> chain: {c.ok ? `${c.rows.toLocaleString()} rows intact` : `broken at #${c.broken_at} — ${c.error}`}</span>
      {/each}
      <button class="btn ghost icon sm right" aria-label="Close" onclick={() => (verify = null)}><Icon name="x" size={14} /></button>
    </div>
  {/if}

  <div class="filters row wrap">
    <select class="input" aria-label="Class" bind:value={f.class}>
      <option value="">All classes</option><option value="event">Events</option><option value="read">Reads (sampled)</option>
    </select>
    <select class="input" aria-label="Outcome" bind:value={f.outcome}>
      <option value="">Any outcome</option><option value="allow">allow</option><option value="deny">deny</option><option value="error">error</option>
    </select>
    <select class="input" aria-label="Environment" bind:value={f.env}>
      <option value="">Any env</option>
      {#each projects.list as p}
        <optgroup label={p.title}>{#each p.envs as e}<option value="{p.name}/{e.name}">{p.name}/{e.name}</option>{/each}</optgroup>
      {/each}
    </select>
    <input class="input" placeholder="Action prefix (kv., config.)" aria-label="Action prefix" bind:value={f.action} style="width:180px" />
    <input class="input" placeholder="Actor" aria-label="Actor" bind:value={f.actor} style="width:130px" />
    <input class="input" placeholder="Resource prefix" aria-label="Resource prefix" bind:value={f.resource} style="width:200px" />
    <input class="input mono" placeholder="Request ID" aria-label="Request ID" bind:value={f.request_id} style="width:160px" />
    {#if filtered}<button class="btn ghost" onclick={reset}><Icon name="x" size={14} /> Clear</button>{/if}
  </div>

  <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
  <div class="card flush" style="overflow:auto" role="region" aria-label="Events" tabindex="0">
    <table class="t">
      <thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Resource</th><th>Env</th><th>Outcome</th><th>IP</th><th></th></tr></thead>
      <tbody>
        {#each items as e (e.id)}
          <tr class="click" class:sel={open === e.id} onclick={() => (open = open === e.id ? null : e.id)}>
            <td class="nowrap small" title={stamp(e.ts)}>{ago(e.ts)}</td>
            <td class="nowrap">
              <Icon name={e.actor_kind === 'service' ? 'bot' : e.actor_kind === 'system' ? 'cog' : 'user'} size={13} />
              {e.actor_name || '—'} <span class="faint small">{e.auth_method}</span>
            </td>
            <td class="nowrap"><code>{e.action}</code>{#if e.count > 1} <span class="badge info" title={e.outcome === 'deny' ? 'repeated refusals' : 'sampled reads'}>×{e.count}</span>{/if}{#if e.class === 'read'} <span class="badge">read</span>{/if}</td>
            <td class="mono small ellipsis" style="max-width:320px">{e.resource}</td>
            <td>{#if e.env}<EnvTag name={e.env} />{/if}</td>
            <td><span class="badge {outcomeClass(e.outcome)}">{e.outcome}</span></td>
            <td class="faint small mono">{e.ip}</td>
            <td class="faint small">#{e.id}</td>
          </tr>
          {#if open === e.id}
            <tr class="detail">
              <td colspan="8">
                <div class="detail-grid">
                  <div><span class="faint">Time</span> {stamp(e.ts)}</div>
                  <div><span class="faint">Request</span>
                    {#if e.request_id}<button class="linkish mono" onclick={() => (f = { ...f, request_id: e.request_id })}>{e.request_id}</button>{:else}—{/if}
                  </div>
                  {#if e.reason}<div class="full"><span class="faint">Reason</span> {e.reason}</div>{/if}
                  {#if e.user_agent}<div class="full"><span class="faint">User agent</span> <span class="small">{e.user_agent}</span></div>{/if}
                  {#if e.detail}<pre class="code-block full">{JSON.stringify(e.detail, null, 2)}</pre>{/if}
                  <div class="full mono small faint">hash {e.hash}<br />prev {e.prev_hash}</div>
                </div>
              </td>
            </tr>
          {/if}
        {:else}
          <tr><td colspan="8" class="empty">No events match.</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
  {#if more}<div style="text-align:center;margin-top:12px"><button class="btn" onclick={() => load(true)}>Load older</button></div>{/if}
</div>

<style>
  .wide { max-width: 1600px; }
  .filters { margin-bottom: 12px; }
  .verify { display: flex; align-items: center; gap: 16px; margin-bottom: 14px; padding: 10px 14px; }
  .verify.good { border-color: color-mix(in srgb, var(--ok) 50%, var(--line)); }
  .verify.good :global(svg:first-child) { color: var(--ok); }
  .verify.bad { border-color: var(--err); }
  .verify.bad :global(svg:first-child) { color: var(--err); }
  tr.detail td { background: var(--bg); }
  .detail-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px 20px; padding: 6px 0; }
  .detail-grid .full { grid-column: 1 / -1; }
  .linkish { border: 0; background: none; color: var(--accent-2); cursor: pointer; padding: 0; }
</style>
