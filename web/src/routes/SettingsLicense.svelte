<script lang="ts">
  import { onMount } from 'svelte';
  import { api, ApiError, q, type LicenseHistoryRow, type LicenseResponse } from '../lib/api';
  import { ask, can, license, setLicense, toast, toastError } from '../lib/state.svelte';
  import { ago } from '../lib/util';
  import Icon from '../lib/components/Icon.svelte';

  let history = $state<LicenseHistoryRow[]>([]);
  let busy = $state(false);
  let fileInput = $state<HTMLInputElement>();

  const day = (ms?: number) => (ms ? new Date(ms).toISOString().slice(0, 10) : '—');
  const badge: Record<string, string> = { active: 'ok', grace: 'warn', expired: 'err', not_yet_valid: 'info', unlicensed: '' };
  const label: Record<string, string> = { active: 'active', grace: 'grace period', expired: 'expired', not_yet_valid: 'not yet valid', unlicensed: 'no license' };

  async function load() {
    try {
      setLicense(await api.get<LicenseResponse>('/v1/license'));
      if (can('audit')) history = (await api.get<{ items: LicenseHistoryRow[] }>('/v1/license/history')).items;
    } catch (e) {
      toastError(e);
    }
  }
  onMount(load);

  async function upload(file: File, force = false, reason = '') {
    const form = new FormData();
    form.append('file', file);
    busy = true;
    try {
      const r = await api.put<LicenseResponse>('/v1/license' + q({ force: force ? '1' : '', reason }), form);
      setLicense(r);
      toast(`License ${r.license.license_id} applied`);
      load();
    } catch (e) {
      if (!force && e instanceof ApiError && e.status === 409 && e.message.includes('force')) {
        const why = await ask({ title: 'Apply this license anyway?', message: e.message, confirm: 'Apply', danger: true, input: { label: 'Reason (audited)', required: true } });
        if (why !== null) return upload(file, true, why);
      } else {
        toastError(e);
      }
    } finally {
      busy = false;
      if (fileInput) fileInput.value = '';
    }
  }

  function picked(e: Event) {
    const f = (e.target as HTMLInputElement).files?.[0];
    if (f) upload(f);
  }

  async function remove() {
    const why = await ask({
      title: 'Remove the license?',
      message: 'CECI goes back to “no license”: licensed features stop for new uses. Data, certificates and identities are not touched, and the file stays in the history.',
      confirm: 'Remove', danger: true, input: { label: 'Reason (audited)', required: true },
    });
    if (why === null) return;
    try {
      setLicense(await api.del<LicenseResponse>('/v1/license' + q({ reason: why })));
      toast('License removed');
      load();
    } catch (e) {
      toastError(e);
    }
  }
</script>

{#if license.status}
  {@const l = license.status}
  <div class="grid cols-2" style="align-items:start">
    <div class="card">
      <h3>License <span class="badge {badge[l.state]}">{label[l.state]}</span></h3>
      <p>{license.message}</p>
      {#if l.license_id}
        <table class="t wraps">
          <tbody>
            <tr><td class="faint">License</td><td class="mono">{l.license_id}</td></tr>
            <tr><td class="faint">Customer</td><td>{l.customer}{l.customer_id ? ` (${l.customer_id})` : ''}</td></tr>
            <tr><td class="faint">Valid</td><td>{day(l.not_before)} to {day(l.not_after)}</td></tr>
            <tr><td class="faint">Grace period</td><td>{l.grace_period_days} days, until {day(l.grace_end)}</td></tr>
            <tr><td class="faint">Features</td><td>{#each l.features as f}<span class="badge accent mono">{f}</span> {:else}<span class="faint">none</span>{/each}</td></tr>
            <tr><td class="faint">Agents</td><td>{l.max_agents ? `up to ${l.max_agents}` : 'unlimited'}{l.seats_used !== null ? `, ${l.seats_used} in use` : ''}</td></tr>
            {#if l.instance}<tr><td class="faint">Bound to</td><td class="mono small">{l.instance}</td></tr>{/if}
            <tr><td class="faint">Signed by</td><td class="mono small">{(l.vendor_key_ids ?? []).join(', ')}</td></tr>
            <tr><td class="faint">Uploaded</td><td>{l.uploaded_by}, {l.uploaded_at ? ago(l.uploaded_at) : ''}</td></tr>
          </tbody>
        </table>
      {/if}
      {#if l.clock_skew}
        <p class="small" style="color:var(--warn)"><Icon name="clock" size={12} /> The system clock is behind {new Date(l.clock_high_water).toLocaleString()}; the license is evaluated at that time.</p>
      {/if}
      <div class="row" style="gap:8px;margin-top:12px">
        {#if can('admin')}
          <input type="file" accept=".cecilic,.json,application/json" bind:this={fileInput} onchange={picked} hidden />
          <button class="btn primary" disabled={busy || l.trust_source === 'none'} onclick={() => fileInput?.click()}>
            <Icon name="upload" /> {busy ? 'Checking…' : l.license_id ? 'Upload a renewed license' : 'Upload a license'}
          </button>
        {/if}
        {#if can('owner') && l.license_id}
          <button class="btn danger" onclick={remove}><Icon name="trash" /> Remove</button>
        {/if}
      </div>
    </div>
    <div class="card">
      <h3>How licensing works</h3>
      <p class="faint small">
        A license is a file signed by the vendor. CECI checks the signature itself, offline: it never contacts a license server.
        A license only switches on licensed features (fleet enrollment, code signing). Everything else works without one, and no
        license state deletes, locks or slows down existing data, certificates or identities. The rules are in
        <code>docs/rfc/RFC-005-ZERO-TRUST-CONTROL-PLANE.md</code>, section 5.
      </p>
      <p class="faint small">
        Vendor keys ({l.trust_source === 'built-in' ? 'built into this build' : l.trust_source === 'config' ? 'from license.trust_bundle' : 'none'}):
        {#each l.trusted_key_ids as k}<code style="overflow-wrap:anywhere">{k}</code> {:else}<b>none</b>: set <code>license.trust_bundle</code> in <code>ceci.yaml</code> to upload licenses.{/each}
      </p>
      <p class="faint small">From a terminal: <code>ceci license verify FILE</code> checks a file offline, <code>ceci license apply FILE</code> applies it.</p>
    </div>
  </div>

  {#if can('audit') && history.length}
    <div class="card flush" style="margin-top:14px">
      <table class="t">
        <thead><tr><th>License</th><th>Customer</th><th>Valid</th><th>Uploaded</th><th>Status</th></tr></thead>
        <tbody>
          {#each history as h (h.id)}
            <tr>
              <td class="mono">{h.license_id}</td>
              <td>{h.customer}</td>
              <td>{day(h.not_before)} to {day(h.not_after)}</td>
              <td class="faint">{h.uploaded_by}, {ago(h.uploaded_at)}</td>
              <td>{#if h.active}<span class="badge ok">in use</span>{:else}<span class="faint">replaced {h.replaced_at ? ago(h.replaced_at) : ''}</span>{/if}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
{/if}
