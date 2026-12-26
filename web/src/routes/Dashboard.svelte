<script lang="ts">
  import { onMount } from 'svelte';
  import { api, enc, type AuditEvent, type Cert } from '../lib/api';
  import { date, expiresIn, statusClass } from '../lib/certs';
  import { link } from '../lib/router.svelte';
  import { can, loadProjects, projects, toastError, ui } from '../lib/state.svelte';
  import { ago, keyLabel } from '../lib/util';
  import Icon from '../lib/components/Icon.svelte';

  let stats = $state<Record<string, any> | null>(null);
  let certs = $state<Cert[]>([]);

  async function load() {
    try {
      api.get<Cert[]>('/v1/certs').then((c) => (certs = c.filter((x) => x.source !== 'ca' && x.status !== 'revoked')), () => {});
      stats = await api.get('/v1/stats');
      loadProjects().catch(() => {});
    } catch (e) {
      toastError(e);
    }
  }
  onMount(() => {
    load();
    const t = setInterval(load, 15000);
    return () => clearInterval(t);
  });

  // Plain-language list of things that need a look; empty means all good.
  const attention = $derived.by(() => {
    const out: { text: string; href: string; bad?: boolean }[] = [];
    if (!stats) return out;
    if (stats.certs_expired > 0) out.push({ text: `${stats.certs_expired} certificate${stats.certs_expired === 1 ? ' has' : 's have'} expired`, href: '/certificates?filter=attention', bad: true });
    if (stats.certs_soon > 0) out.push({ text: `${stats.certs_soon} certificate${stats.certs_soon === 1 ? '' : 's'} expire${stats.certs_soon === 1 ? 's' : ''} within 30 days`, href: '/certificates?filter=attention' });
    if (stats.backup?.last_at && !stats.backup.last_ok) out.push({ text: `The last backup failed: ${stats.backup.last_error}`, href: '/settings/backups', bad: true });
    else if (stats.backup?.stale) out.push({ text: 'No backup for longer than the schedule allows', href: '/settings/backups', bad: true });
    else if (stats.backup && !stats.backup.schedule) out.push({ text: 'Backups are not scheduled', href: '/settings/backups' });
    if (stats.denied_24h > 0) out.push({ text: `${stats.denied_24h} request${stats.denied_24h === 1 ? ' was' : 's were'} refused in the last 24 hours`, href: '/audit?outcome=deny', bad: true });
    return out;
  });

  function outcomeClass(e: AuditEvent) {
    return e.outcome === 'allow' ? 'ok' : e.outcome === 'deny' ? 'err' : 'warn';
  }
</script>

<div class="page">
  <div class="page-head">
    <h1>Your projects</h1>
    <span class="sub">Each project keeps its own environments, settings and data.</span>
    {#if can('admin')}<div class="right"><button class="btn primary" onclick={() => (ui.newProjectOpen = true)}><Icon name="plus" /> New project</button></div>{/if}
  </div>

  {#if stats}
    {#if attention.length}
      <div class="card attention">
        <Icon name="alert" size={16} />
        <div class="col grow">
          {#each attention as a}<a href={a.href} use:link class:bad={a.bad}>{a.text} →</a>{/each}
        </div>
      </div>
    {:else}
      <div class="card allgood"><Icon name="check" size={15} /> Everything looks fine: no expiring certificates, no refused requests.</div>
    {/if}
  {/if}

  <div class="projects">
    {#each projects.list as p (p.id)}
      <a class="card project" href="/p/{enc(p.name)}/overview" use:link style="--c:{p.color || 'var(--accent)'}">
        <div class="row ptitle"><span class="pdot"></span><b class="grow ellipsis">{p.title}</b><Icon name="chevron" size={14} /></div>
        {#if p.description}<div class="faint small pdesc">{p.description}</div>{/if}
        <div class="row envchips">
          {#each p.envs as e}<span class="echip"><span class="edot" style="background:{e.color || 'var(--text-3)'}"></span>{e.name}</span>{/each}
        </div>
        <div class="faint small">
          {p.configs} config file{p.configs === 1 ? '' : 's'} · {p.collections} collection{p.collections === 1 ? '' : 's'} ·
          {p.services.length ? `${p.services.length} app${p.services.length === 1 ? '' : 's'}` : 'no apps yet'}
        </div>
      </a>
    {/each}
    {#if can('admin')}
      <button class="card project new" onclick={() => (ui.newProjectOpen = true)}>
        <Icon name="plus" size={22} />
        <b>New project</b>
        <span class="faint small">A website, an API, a side project…</span>
      </button>
    {/if}
  </div>

  <div class="cols">
    <section>
      <div class="row" style="margin:0 0 8px"><h3 style="margin:0">Certificates by expiry</h3><a class="right small" href="/certificates" use:link>All →</a></div>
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
                  <td class="ellipsis faint small fill" title={e.resource}>{e.resource}</td>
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
    <span>Press <kbd>{keyLabel('K')}</kbd> anywhere to jump to a config, collection or action.</span>
  </div>
</div>

<style>
  .attention, .allgood { display: flex; gap: 10px; align-items: flex-start; margin-bottom: 18px; font-size: 13.5px; }
  .attention { border-color: color-mix(in srgb, var(--warn) 50%, var(--line)); color: var(--warn); }
  .attention .col { display: flex; flex-direction: column; gap: 4px; }
  .attention a { color: var(--warn); }
  .attention a.bad { color: var(--err); }
  .allgood { align-items: center; color: var(--text-2); }
  .allgood :global(svg) { color: var(--ok); }
  .projects { display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 12px; margin-bottom: 26px; }
  .project {
    display: flex; flex-direction: column; gap: 10px; color: var(--text); border-top: 3px solid var(--c);
    transition: border-color .12s, transform .12s; min-height: 132px; text-align: left; font: inherit; cursor: pointer;
  }
  .project:hover { text-decoration: none; transform: translateY(-1px); border-color: var(--c); }
  .ptitle { gap: 9px; align-items: center; font-size: 15px; }
  .ptitle :global(svg) { color: var(--text-3); }
  .pdot { width: 10px; height: 10px; border-radius: 3px; background: var(--c); }
  .pdesc { display: -webkit-box; -webkit-line-clamp: 2; line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; }
  .envchips { flex-wrap: wrap; gap: 6px; margin-top: auto; }
  .echip { display: inline-flex; align-items: center; gap: 5px; font-size: 12px; padding: 2px 8px; border-radius: 999px; background: var(--bg); border: 1px solid var(--line); color: var(--text-2); }
  .edot { width: 7px; height: 7px; border-radius: 50%; }
  .project.new { align-items: center; justify-content: center; gap: 6px; border: 1px dashed var(--line); background: none; color: var(--text-2); }
  .project.new:hover { border-color: var(--accent); color: var(--text); }
  .project.new :global(svg) { color: var(--accent-2); }
  .cols { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.4fr); gap: 20px; }
  .tip { margin-top: 20px; display: flex; gap: 10px; align-items: center; color: var(--text-2); font-size: 13px; }
  @media (max-width: 1000px) { .cols { grid-template-columns: minmax(0, 1fr); } }
</style>
