<script lang="ts">
  import { onMount } from 'svelte';
  import { api, enc, type CertProfile } from '../api';
  import { ask, can, toast, toastError } from '../state.svelte';
  import Icon from './Icon.svelte';

  // Certificate profiles (RFC-005 section 6.5): everyone sees them; owners
  // add, change and delete custom ones. Built-ins are fixed.
  let profiles = $state<CertProfile[]>([]);
  let editing = $state<string | null>(null); // name being edited, '' = new
  let form = $state({ name: '', base: 'client', ttl: '', renew_at: '', short_lived: false, capabilities: false });
  let saving = $state(false);
  const owner = $derived(can('owner'));

  async function load() {
    try {
      profiles = (await api.get<{ profiles: CertProfile[] }>('/v1/cert-profiles')).profiles;
    } catch (e) {
      toastError(e);
    }
  }
  onMount(load);

  const inUse = (p: CertProfile) => !!p.uses && p.uses.certificates + p.uses.enroll_tokens + p.uses.fleet_tokens > 0;

  function edit(p: CertProfile | null) {
    editing = p ? p.name : '';
    form = p
      ? { name: p.name, base: p.base, ttl: p.ttl ?? '', renew_at: p.renew_at ? String(p.renew_at) : '', short_lived: !!p.short_lived, capabilities: !!p.capabilities }
      : { name: '', base: 'client', ttl: '', renew_at: '', short_lived: false, capabilities: false };
  }

  async function save(e: Event) {
    e.preventDefault();
    saving = true;
    const body: Record<string, unknown> = { base: form.base, short_lived: form.short_lived, capabilities: form.capabilities };
    if (form.ttl.trim()) body.ttl = form.ttl.trim();
    if (form.renew_at.trim()) body.renew_at = Number(form.renew_at);
    try {
      if (editing === '') await api.post('/v1/cert-profiles', { name: form.name.trim(), ...body });
      else await api.put(`/v1/cert-profiles/${enc(editing!)}`, body);
      toast(editing === '' ? `Profile ${form.name} created` : `Profile ${editing} saved`);
      editing = null;
      await load();
    } catch (err) {
      toastError(err);
    } finally {
      saving = false;
    }
  }

  async function remove(p: CertProfile) {
    const ok = await ask({ title: `Delete profile ${p.name}?`, message: 'Nothing uses it. This cannot be undone.', confirm: 'Delete', danger: true });
    if (ok === null) return;
    try {
      await api.del(`/v1/cert-profiles/${enc(p.name)}`);
      toast(`Deleted ${p.name}`);
      await load();
    } catch (err) {
      toastError(err);
    }
  }
</script>

<div class="profiles">
  <div class="row small"><b>Certificate profiles</b>
    {#if owner && editing === null}<button class="btn ghost sm right" onclick={() => edit(null)}><Icon name="plus" size={13} /> New profile</button>{/if}
  </div>
  <table class="small">
    <thead><tr><th>Name</th><th>Kind</th><th>Lifetime</th><th>Renews at</th>{#if owner}<th>Used by</th><th></th>{/if}</tr></thead>
    <tbody>
      {#each profiles as p (p.name)}
        <tr>
          <td class="mono">{p.name} {#if p.builtin}<span class="badge">built-in</span>{/if}</td>
          <td>{p.base}{#if p.short_lived} · short-lived{/if}{#if p.capabilities} · capabilities{/if}</td>
          <td>{p.ttl || 'default'}</td>
          <td>{p.renew_at ? Math.round(p.renew_at * 100) + '%' : '2/3'}</td>
          {#if owner}
            <td class="faint">{p.uses ? `${p.uses.certificates} certs · ${p.uses.enroll_tokens + p.uses.fleet_tokens} tokens` : ''}</td>
            <td class="nowrap">
              {#if !p.builtin}
                <button class="btn ghost sm" onclick={() => edit(p)}>Edit</button>
                <button class="btn ghost sm" disabled={inUse(p)} title={inUse(p) ? 'In use' : 'Delete'} onclick={() => remove(p)}><Icon name="trash" size={13} /></button>
              {/if}
            </td>
          {/if}
        </tr>
      {/each}
    </tbody>
  </table>
  {#if editing !== null}
    <form class="grid" onsubmit={save}>
      <label class="field">Name <input class="input mono" bind:value={form.name} disabled={editing !== ''} required placeholder="short-client-2h" /></label>
      <label class="field">Kind
        <select class="input" bind:value={form.base} disabled={editing !== '' && inUse(profiles.find((x) => x.name === editing)!)}>
          <option>client</option><option>server</option><option>server+client</option>
        </select>
      </label>
      <label class="field">Lifetime <input class="input" bind:value={form.ttl} placeholder="default, or 2h, 30d…" /></label>
      <label class="field">Renew at (fraction) <input class="input" bind:value={form.renew_at} placeholder="0.5 (default 2/3)" /></label>
      <label class="row small"><input type="checkbox" bind:checked={form.short_lived} /> Short-lived (1h to 24h lifetime)</label>
      <label class="row small"><input type="checkbox" bind:checked={form.capabilities} disabled={form.base !== 'client'} /> Capabilities extension (short-lived client only)</label>
      <div class="row full">
        <span class="faint small">While a profile is in use only its lifetime and renewal point can change; renewals pick it up.</span>
        <button class="btn sm right" type="button" onclick={() => (editing = null)}>Cancel</button>
        <button class="btn primary sm" disabled={saving}>{editing === '' ? 'Create' : 'Save'}</button>
      </div>
    </form>
  {/if}
</div>

<style>
  .profiles { margin-top: 12px; display: flex; flex-direction: column; gap: 8px; }
  table { width: 100%; border-collapse: collapse; }
  th { text-align: left; font-weight: 500; color: var(--text-3); }
  td, th { padding: 4px 6px; border-bottom: 1px solid var(--line); }
  .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
  .full { grid-column: 1 / -1; }
</style>
