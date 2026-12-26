<script lang="ts">
  import { onMount } from 'svelte';
  import { api, ApiError } from '../lib/api';
  import { link } from '../lib/router.svelte';
  import { ask, session, toast, toastError } from '../lib/state.svelte';
  import { ago } from '../lib/util';
  import Icon from '../lib/components/Icon.svelte';
  import EnvTag from '../lib/components/EnvTag.svelte';

  type CR = { id: number; env: string; config: string; action: string; summary: Record<string, string[]>; base_version: number; reason: string;
    message: string; requested_by: string; status: string; decided_by?: string; decision_note?: string; result_version?: number;
    created_at: number; expires_at: number; decided_at?: number };
  let list = $state<{ change_request: CR; can_decide: boolean }[]>([]);
  let filter = $state('pending');
  let open = $state<Record<string, any> | null>(null);

  async function load() {
    try {
      list = await api.get(`/v1/changes?status=${filter}`);
    } catch (e) {
      toastError(e);
    }
  }
  onMount(load);

  async function show(id: number) {
    try {
      open = await api.get(`/v1/changes/${id}`);
    } catch (e) {
      toastError(e);
    }
  }

  async function decide(cr: CR, verb: 'approve' | 'reject') {
    const mine = cr.requested_by === session.me?.principal.name;
    const note = await ask({
      title: verb === 'approve' ? `Approve and apply #${cr.id}?` : mine ? `Withdraw #${cr.id}?` : `Reject #${cr.id}?`,
      message: verb === 'approve' ? `${cr.config} in ${cr.env} changes now, as ${cr.requested_by}'s change, approved by you.` : 'Nothing is applied.',
      confirm: verb === 'approve' ? 'Approve' : mine ? 'Withdraw' : 'Reject', danger: verb !== 'approve',
      input: { label: 'Note (optional)' },
    });
    if (note === null) return;
    try {
      await api.post(`/v1/changes/${cr.id}/${verb}`, { note });
      toast(verb === 'approve' ? `Applied ${cr.config} in ${cr.env}` : 'Done');
      open = null;
      load();
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) { toast(e.message, 'err'); open = null; load(); } else toastError(e);
    }
  }

  const badge = (s: string) => ({ pending: 'warn', approved: 'ok', rejected: 'err', failed: 'err', cancelled: '', expired: '' })[s] ?? '';
</script>

<div class="page">
  <div class="row" style="margin-bottom:14px">
    <h1>Approvals</h1>
    <select class="input right" style="width:auto" aria-label="Show" bind:value={filter} onchange={load}>
      <option value="pending">Waiting</option>
      <option value="all">All</option>
    </select>
  </div>
  <p class="faint small">Environments with <b>four-eyes</b> on keep config changes here until a second person approves them. The change is then applied as its author's, with the approver in the audit log.</p>
  <div class="card flush">
    <table class="t">
      <thead><tr><th>#</th><th>Change</th><th>Keys</th><th>By</th><th>Status</th><th></th></tr></thead>
      <tbody>
        {#each list as { change_request: cr, can_decide } (cr.id)}
          <tr class="click" onclick={() => show(cr.id)}>
            <td class="mono faint">{cr.id}</td>
            <td><EnvTag name={cr.env} /> <b class="mono">{cr.config}</b> <span class="faint">{cr.action}</span>{#if cr.reason}<div class="faint small">{cr.reason}</div>{/if}</td>
            <td class="small">
              {#each Object.entries(cr.summary ?? {}) as [kind, keys]}{#if keys?.length}<span class="badge">{kind}: {keys.join(', ')}</span> {/if}{/each}
            </td>
            <td class="small">{cr.requested_by}<div class="faint">{ago(cr.created_at)}</div></td>
            <td><span class="badge {badge(cr.status)}">{cr.status}</span>{#if cr.decided_by}<div class="faint small">by {cr.decided_by}</div>{/if}</td>
            <td style="text-align:right" class="nowrap" onclick={(e) => e.stopPropagation()}>
              {#if can_decide}
                <button class="btn sm primary" onclick={() => decide(cr, 'approve')}><Icon name="check" size={13} /> Approve</button>
                <button class="btn sm" onclick={() => decide(cr, 'reject')}>Reject</button>
              {:else if cr.status === 'pending' && cr.requested_by === session.me?.principal.name}
                <button class="btn sm" onclick={() => decide(cr, 'reject')}>Withdraw</button>
              {/if}
            </td>
          </tr>
        {:else}
          <tr><td colspan="6" class="faint">{filter === 'pending' ? 'Nothing is waiting for approval.' : 'No change requests yet.'}</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
</div>

{#if open}
  {@const cr = open.change_request as CR}
  <div class="drawer">
    <div class="row"><h2>#{cr.id} · {cr.config} in {cr.env}</h2><button class="btn ghost icon sm right" onclick={() => (open = null)} aria-label="Close"><Icon name="x" /></button></div>
    <p class="small">{cr.action} requested by <b>{cr.requested_by}</b> {ago(cr.created_at)}, on version {cr.base_version}{cr.reason ? `: ${cr.reason}` : ''}</p>
    {#if open.why_not && cr.status === 'pending'}<p class="faint small">You cannot decide: {open.why_not}.</p>{/if}
    {#if open.proposed !== undefined}
      <div class="grid cols-2">
        <div><b class="small">Now (v{open.current_version ?? '—'})</b><pre class="code-block">{open.current ?? '(does not exist)'}</pre></div>
        <div><b class="small">Proposed</b><pre class="code-block">{open.proposed}</pre></div>
      </div>
    {:else if cr.action === 'rollback'}
      <p>Restore version {open.rollback_to}.</p>
    {:else if cr.action === 'delete'}
      <p>Delete this config with all its versions.</p>
    {:else}
      <p class="faint small">You can see which keys change, not their values.</p>
    {/if}
    <p><a href="/configs/{cr.env}/{cr.config}" use:link>Open {cr.config}</a></p>
  </div>
{/if}

<style>
  .drawer { position: fixed; top: 0; right: 0; bottom: 0; width: min(760px, 100vw); background: var(--bg-2); border-left: 1px solid var(--line);
    box-shadow: var(--shadow); padding: 18px; z-index: 40; overflow: auto; }
  pre { max-height: 60vh; overflow: auto; }
</style>
