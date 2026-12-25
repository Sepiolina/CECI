<script lang="ts">
  import { onMount } from 'svelte';
  import { api, ApiError, q, type CertProfile, type FleetToken, type FleetTokenCreated, type Host, type HostPage, type HostStatus } from '../lib/api';
  import { ask, currentProject, featureOn, toast, toastError } from '../lib/state.svelte';
  import { ago, copy, stamp } from '../lib/util';
  import Icon from '../lib/components/Icon.svelte';
  import FeatureOff from '../lib/components/FeatureOff.svelte';

  // Fleet for the current project (RFC-005 section 9): bootstrap tokens
  // (admins), and the host inventory with search, filters, paging and
  // bulk revoke. The token list answers 403 for non-admins, which hides
  // every admin control.
  let tokens = $state<FleetToken[] | null>(null);
  let created = $state<FleetTokenCreated | null>(null);
  let profiles = $state<CertProfile[]>([]);
  let showNew = $state(false);
  let draft = $state({ name: '', service: '', env: '', cert_profile: 'short-client-24h', cidrs: '', max_uses: 500, expires_in: '7d' });

  let hosts = $state<Host[]>([]);
  let counts = $state<Partial<Record<HostStatus, number>>>({});
  let next = $state('');
  let loading = $state(false);
  let denied = $state(false);
  let search = $state('');
  let status = $state('');
  let sort = $state('hostname');
  let selected = $state<Set<number>>(new Set());

  const admin = $derived(tokens !== null);
  const project = $derived(currentProject());

  async function loadTokens() {
    try {
      tokens = await api.get<FleetToken[]>('/v1/fleet-tokens');
    } catch (e) {
      tokens = null;
      if (!(e instanceof ApiError && e.status === 403)) toastError(e);
    }
  }

  function filter() {
    return { q: search.trim(), state: status };
  }

  async function loadHosts(more = false) {
    loading = true;
    try {
      const page = await api.get<HostPage>('/v1/hosts' + q({ ...filter(), sort, limit: 200, cursor: more ? next : '', counts: more ? '' : 1 }));
      hosts = more ? [...hosts, ...page.hosts] : page.hosts;
      if (page.counts) counts = page.counts;
      next = page.next_cursor;
      denied = false;
      if (!more) selected = new Set();
    } catch (e) {
      if (e instanceof ApiError && e.status === 403) denied = true;
      else toastError(e);
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    loadTokens();
    loadHosts();
    api.get<{ profiles: CertProfile[] }>('/v1/cert-profiles').then((r) => (profiles = r.profiles.filter((x) => x.base === 'client'))).catch(() => {});
  });

  let timer: ReturnType<typeof setTimeout> | undefined;
  function searchSoon() {
    clearTimeout(timer);
    timer = setTimeout(() => loadHosts(), 250);
  }

  async function createToken(e: Event) {
    e.preventDefault();
    try {
      created = await api.post<FleetTokenCreated>('/v1/fleet-tokens', {
        name: draft.name, service: draft.service, env: draft.env || undefined, cert_profile: draft.cert_profile,
        allow_cidrs: draft.cidrs.split(/[\s,]+/).filter(Boolean), max_uses: Number(draft.max_uses), expires_in: draft.expires_in,
      });
      showNew = false;
      loadTokens();
    } catch (err) {
      toastError(err);
    }
  }

  async function revokeToken(t: FleetToken) {
    const reason = await ask({
      title: `Revoke fleet token ${t.name}?`,
      message: 'No new machine can enroll with it. Hosts it already enrolled keep working.',
      confirm: 'Revoke token', danger: true, input: { label: 'Reason', required: true },
    });
    if (reason === null) return;
    try {
      await api.post(`/v1/fleet-tokens/${t.id}/revoke`, { reason });
      toast(`Revoked ${t.name}`);
    } catch (e) {
      toastError(e);
    }
    loadTokens();
  }

  function toggle(id: number) {
    const s = new Set(selected);
    if (s.has(id)) s.delete(id);
    else s.add(id);
    selected = s;
  }
  const selectable = $derived(hosts.filter((h) => !h.revoked_at));
  const allSelected = $derived(selectable.length > 0 && selectable.every((h) => selected.has(h.id)));
  function toggleAll() {
    selected = allSelected ? new Set() : new Set(selectable.map((h) => h.id));
  }

  // Revoke the selected hosts, or every active host matching the filter.
  // The count shown is checked again by the server (expect_count).
  async function revokeHosts(byFilter: boolean) {
    const body: Record<string, unknown> = byFilter ? { filter: filter() } : { ids: [...selected] };
    let count = selected.size;
    try {
      if (byFilter) count = (await api.post<{ count: number }>('/v1/hosts/revoke', { ...body, reason: 'preview', dry_run: true })).count;
    } catch (e) {
      toastError(e);
      return;
    }
    if (count === 0) {
      toast('No active host matches', 'info');
      return;
    }
    const reason = await ask({
      title: `Revoke ${count} host${count === 1 ? '' : 's'}?`,
      message: `Their certificates are revoked at once and they stop authenticating. This cannot be undone: a revoked machine can enroll again only after its host record is deleted.`,
      confirm: `Revoke ${count}`, danger: true,
      input: { label: 'Reason', placeholder: 'e.g. plant 2 decommissioned', required: true },
    });
    if (reason === null) return;
    try {
      const res = await api.post<{ count: number }>('/v1/hosts/revoke', { ...body, reason, expect_count: count });
      toast(`Revoked ${res.count} host${res.count === 1 ? '' : 's'}`);
    } catch (e) {
      toastError(e);
    }
    loadHosts();
  }

  async function deleteHost(h: Host) {
    const ok = await ask({
      title: `Delete the record of host ${h.id} (${h.hostname})?`,
      message: 'The machine may then enroll again with a fleet token. Its audit history stays.',
      confirm: 'Delete', danger: true,
    });
    if (ok === null) return;
    try {
      await api.del(`/v1/hosts/${h.id}`);
      toast('Host record deleted');
    } catch (e) {
      toastError(e);
    }
    loadHosts();
  }

  const badge = (s: string) => ({ ok: 'ok', 'renew-due': 'warn', stale: 'warn', expired: 'err', revoked: 'err', active: 'ok', 'used-up': '' })[s] ?? '';
</script>

<div class="page">
  <div class="row" style="margin-bottom:6px"><h1>Fleet</h1></div>
  <FeatureOff name="fleet">Fleet enrollment is turned off: no new machines can join. The ones below keep working, and you can still revoke them.</FeatureOff>
  <p class="faint small">
    Machines enrolled with a fleet token in <b>{project?.title ?? ''}</b>. Each host has its own short-lived certificate,
    renewed by <span class="mono">ceci agent</span>, which also reports in once per check.
  </p>

  {#if admin}
    <div class="row" style="margin:12px 0 8px">
      <h2>Fleet tokens</h2>
      <button class="btn sm right" disabled={!featureOn('fleet')} onclick={() => (showNew = !showNew)}><Icon name="plus" size={13} /> New token</button>
    </div>

    {#if created}
      <div class="card" style="margin-bottom:12px">
        <div class="row"><b>Token {created.info.name}: shown once</b><button class="btn sm ghost right" onclick={() => (created = null)}><Icon name="x" size={13} /></button></div>
        <p class="small faint">Run on each machine (as administrator). It writes the identity and a starter agent configuration.</p>
        {#each [['Linux', created.commands.linux], ['Windows (PowerShell)', created.commands.windows]] as [label, cmd]}
          <div class="small" style="margin-top:8px">{label}</div>
          <div class="row"><code class="mono small cmd">{cmd}</code>
            <button class="btn sm ghost" onclick={async () => toast((await copy(cmd)) ? 'Copied' : 'Copy failed', 'info')}><Icon name="copy" size={13} /></button></div>
        {/each}
      </div>
    {/if}

    {#if showNew}
      <form class="card grid" style="margin-bottom:12px" onsubmit={createToken}>
        <label>Name <input class="input" required bind:value={draft.name} placeholder="audit-agents-plant2" /></label>
        <label>Service
          <select class="input" required bind:value={draft.service}>
            <option value="" disabled>choose</option>
            {#each project?.services ?? [] as s}<option>{s}</option>{/each}
          </select>
        </label>
        <label>Environment (optional)
          <select class="input" bind:value={draft.env}>
            <option value="">none</option>
            {#each project?.envs ?? [] as e}<option>{e.name}</option>{/each}
          </select>
        </label>
        <label>Certificate profile
          <select class="input" bind:value={draft.cert_profile}>
            {#each profiles as p}<option>{p.name}</option>{/each}
          </select>
        </label>
        <label>Allowed networks <input class="input" required bind:value={draft.cidrs} placeholder="10.20.0.0/16, 10.21.0.0/16" /></label>
        <label>Uses <input class="input" type="number" min="1" max="100000" bind:value={draft.max_uses} /></label>
        <label>Valid for <input class="input" bind:value={draft.expires_in} placeholder="7d (at most 90d)" /></label>
        <div class="row"><button class="btn primary sm right" type="submit">Create token</button></div>
        <p class="faint small span">The service must be bound only inside this project (plus viewer on trust) and may not be an admin.</p>
      </form>
    {/if}

    <div class="card flush" style="margin-bottom:16px">
      <table class="t">
        <thead><tr><th>Name</th><th>Service</th><th>Networks</th><th>Uses</th><th>Expires</th><th>Status</th><th></th></tr></thead>
        <tbody>
          {#each tokens ?? [] as t (t.id)}
            <tr>
              <td><b>{t.name}</b><div class="faint small">{t.cert_profile}{t.env ? ` · ${t.env}` : ''} · by {t.created_by}</div></td>
              <td class="small">{t.service}</td>
              <td class="mono small">{t.allow_cidrs.join(', ')}</td>
              <td class="small">{t.uses} / {t.max_uses}</td>
              <td class="small">{stamp(t.expires_at)}</td>
              <td><span class="badge {badge(t.status)}">{t.status}</span></td>
              <td style="text-align:right">{#if !t.revoked_at}<button class="btn sm" onclick={() => revokeToken(t)}><Icon name="ban" size={13} /> Revoke</button>{/if}</td>
            </tr>
          {:else}
            <tr><td colspan="7" class="faint">No fleet tokens yet.</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}

  {#if denied}
    <div class="empty"><div class="big">You cannot see the hosts of this project</div></div>
  {:else}
    <div class="row wrap" style="margin:6px 0 8px; gap:8px">
      <h2>Hosts</h2>
      {#each ['ok', 'renew-due', 'stale', 'expired', 'revoked'] as s}
        <button class="badge {badge(s)} chip" class:on={status === s} onclick={() => { status = status === s ? '' : s; loadHosts(); }}>{s} {counts[s as HostStatus] ?? 0}</button>
      {/each}
      <input class="input right" style="width:220px" placeholder="Search hostnames" bind:value={search} oninput={searchSoon} />
      <select class="input" style="width:auto" aria-label="Sort by" bind:value={sort} onchange={() => loadHosts()}>
        <option value="hostname">by name</option>
        <option value="not_after">by expiry</option>
        <option value="last_seen">by last seen</option>
      </select>
    </div>
    {#if admin}
      <div class="row" style="gap:8px; margin-bottom:8px">
        <button class="btn sm" disabled={selected.size === 0} onclick={() => revokeHosts(false)}><Icon name="ban" size={13} /> Revoke selected ({selected.size})</button>
        <button class="btn sm" disabled={!search && !status} onclick={() => revokeHosts(true)} title="Every active host matching the search and status">Revoke all matching…</button>
      </div>
    {/if}
    <div class="card flush">
      <table class="t">
        <thead><tr>
          {#if admin}<th><input type="checkbox" aria-label="Select all" checked={allSelected} onchange={toggleAll} /></th>{/if}
          <th>Host</th><th>System</th><th>Last seen</th><th>Certificate</th><th>Status</th><th></th>
        </tr></thead>
        <tbody>
          {#each hosts as h (h.id)}
            <tr>
              {#if admin}<td>{#if !h.revoked_at}<input type="checkbox" aria-label="Select this host" checked={selected.has(h.id)} onchange={() => toggle(h.id)} />{/if}</td>{/if}
              <td><b>{h.hostname}</b><div class="faint small">#{h.id} · {h.service}{h.fleet_token ? ` · ${h.fleet_token}` : ''}</div></td>
              <td class="small">{h.os}/{h.arch}<div class="faint">{h.agent_version}</div></td>
              <td class="small">{h.last_seen_at ? ago(h.last_seen_at) : 'never'}<div class="faint mono">{h.last_ip}</div></td>
              <td class="small"><span class="mono">{h.serial.slice(0, 12)}…</span><div class="faint">until {stamp(h.not_after)}</div></td>
              <td><span class="badge {badge(h.status)}">{h.status}</span>{#if h.revoke_reason}<div class="faint small">{h.revoke_reason}</div>{/if}</td>
              <td style="text-align:right">{#if admin && h.revoked_at}<button class="btn sm ghost" title="Delete the host record" onclick={() => deleteHost(h)}><Icon name="trash" size={13} /></button>{/if}</td>
            </tr>
          {:else}
            <tr><td colspan={admin ? 7 : 6} class="faint">{loading ? 'Loading…' : search || status ? 'No host matches.' : 'No hosts yet: create a fleet token and run the command it shows on each machine.'}</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
    {#if next}
      <div class="row" style="margin-top:8px"><button class="btn sm" disabled={loading} onclick={() => loadHosts(true)}>Load more</button>
        <span class="faint small">Showing {hosts.length} hosts.</span></div>
    {/if}
  {/if}
</div>

<style>
  h2 { margin: 0 8px 0 0; }
  .wrap { flex-wrap: wrap; }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 10px; }
  .grid label { display: flex; flex-direction: column; gap: 4px; font-size: 13px; }
  .span { grid-column: 1 / -1; margin: 0; }
  .cmd { flex: 1; overflow-x: auto; white-space: nowrap; padding: 6px 8px; background: var(--bg-2, rgba(127, 127, 127, 0.08)); border-radius: 6px; }
  .chip { cursor: pointer; border: 1px solid transparent; }
  .chip.on { border-color: currentColor; }
</style>
