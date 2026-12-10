<script lang="ts">
  import { onMount } from 'svelte';
  import { api, enc, type AuditEvent, type Cert } from '../lib/api';
  import { date, expiresIn, statusClass } from '../lib/certs';
  import { link } from '../lib/router.svelte';
  import { can, envs, toastError } from '../lib/state.svelte';
  import { ago } from '../lib/util';
  import Icon from '../lib/components/Icon.svelte';
  import EnvTag from '../lib/components/EnvTag.svelte';

  let stats = $state<Record<string, any> | null>(null);
  let certs = $state<Cert[]>([]);

  async function load() {
    try {
      api.get<Cert[]>('/v1/certs').then((c) => (certs = c.filter((x) => x.source !== 'ca' && x.status !== 'revoked')), () => {});
      stats = await api.get('/v1/stats');
    } catch (e) {
      toastError(e);
    }
  }
  onMount(() => {
    load();
    const t = setInterval(load, 15000);
    return () => clearInterval(t);
  });

  const tiles = $derived(
    stats
      ? [
          { label: 'Certificates', value: stats.certs, href: '/certificates', icon: 'cert' },
          { label: 'Config files', value: stats.configs, href: '/configs', icon: 'file' },
          { label: 'Collections', value: stats.collections, href: '/collections', icon: 'db' },
          { label: 'Live keys', value: stats.keys, href: '/collections', icon: 'key' },
          { label: 'Keys expiring < 1h', value: stats.expiring_1h, href: '/collections', icon: 'clock', warn: stats.expiring_1h > 0 },
          { label: 'Events (24h)', value: stats.events_24h, href: '/audit', icon: 'activity' },
          { label: 'Certs expiring < 30d', value: stats.certs_soon + stats.certs_expired, href: '/certificates?filter=attention', icon: 'alert', warn: stats.certs_soon > 0, bad: stats.certs_expired > 0 },
          { label: 'Denied (24h)', value: stats.denied_24h, href: '/audit?outcome=deny', icon: 'alert', bad: stats.denied_24h > 0 },
        ]
      : [],
  );

  function outcomeClass(e: AuditEvent) {
    return e.outcome === 'allow' ? 'ok' : e.outcome === 'deny' ? 'err' : 'warn';
  }
</script>

<div class="page">
  <div class="page-head">
    <h1>Dashboard</h1>
    <span class="sub">Overview of this CECI instance</span>
  </div>

  <div class="grid cols-4" style="margin-bottom:20px">
    {#each tiles as t}
      <a class="card tile" href={t.href} use:link class:warn={t.warn} class:bad={t.bad}>
        <div class="row faint small"><Icon name={t.icon} size={14} /> {t.label}</div>
        <div class="num">{t.value.toLocaleString()}</div>
      </a>
    {:else}
      {#each Array(8) as _}<div class="card tile skeleton"></div>{/each}
    {/each}
  </div>

  <div class="cols">
    <section>
      <h3>Environments</h3>
      <div class="col">
        {#each envs.list as e}
          <div class="card row env">
            <EnvTag name={e.name} />
            <span class="faint small grow">{e.configs} config{e.configs === 1 ? '' : 's'} · {e.collections} collection{e.collections === 1 ? '' : 's'}</span>
            <a class="btn sm" href="/configs" use:link>Configs</a>
            <a class="btn sm" href="/collections" use:link>Collections</a>
          </div>
        {:else}
          <div class="card empty">No environments yet. <a href="/settings/environments" use:link>Create one</a></div>
        {/each}
      </div>
      <div class="row" style="margin:20px 0 8px"><h3 style="margin:0">Certificates by expiry</h3><a class="right small" href="/certificates" use:link>All →</a></div>
      <div class="card flush">
        <table class="t">
          <tbody>
            {#each certs.slice(0, 6) as c (c.id)}
              <tr>
                <td><a class="mono" href="/certificates/{enc(c.name)}" use:link>{c.name}</a></td>
                <td class="faint small nowrap">{date(c.not_after)}</td>
                <td style="text-align:right"><span class="badge {statusClass[c.status]}">{expiresIn(c.not_after)}</span></td>
              </tr>
            {:else}
              <tr><td class="faint">No certificates yet. <a href="/certificates" use:link>Issue or import one</a></td></tr>
            {/each}
          </tbody>
        </table>
      </div>
    </section>
    {#if can('audit')}
      <section>
        <div class="row" style="margin-bottom:8px"><h3 style="margin:0">Recent activity</h3><a class="right small" href="/audit" use:link>Open audit log →</a></div>
        <div class="card flush">
          <table class="t">
            <tbody>
              {#each stats?.recent ?? [] as e (e.id)}
                <tr>
                  <td class="nowrap faint small">{ago(e.ts)}</td>
                  <td class="nowrap">{e.actor_name || '—'}</td>
                  <td><code>{e.action}</code></td>
                  <td class="ellipsis faint small" style="max-width:240px">{e.resource}</td>
                  <td><span class="badge {outcomeClass(e)}">{e.outcome}</span></td>
                </tr>
              {:else}
                <tr><td class="faint">Nothing yet.</td></tr>
              {/each}
            </tbody>
          </table>
        </div>
      </section>
    {/if}
  </div>

  <div class="card tip">
    <Icon name="command" />
    <span>Press <kbd>⌘K</kbd> / <kbd>Ctrl K</kbd> anywhere to jump to a config, collection or action.</span>
  </div>
</div>

<style>
  .tile { display: flex; flex-direction: column; gap: 6px; color: var(--text); transition: border-color .12s, transform .12s; }
  .tile:hover { text-decoration: none; border-color: var(--accent); transform: translateY(-1px); }
  .tile .num { font-size: 26px; font-weight: 650; letter-spacing: -0.02em; font-variant-numeric: tabular-nums; }
  .tile.warn .num { color: var(--warn); }
  .tile.bad .num { color: var(--err); }
  .skeleton { height: 82px; opacity: .5; }
  .cols { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.4fr); gap: 20px; }
  .env { padding: 10px 12px; }
  .tip { margin-top: 20px; display: flex; gap: 10px; align-items: center; color: var(--text-2); font-size: 13px; }
  @media (max-width: 1000px) { .cols { grid-template-columns: 1fr; } }
</style>
