<script lang="ts">
  import { onMount } from 'svelte';
  import { api, type Passkey } from '../api';
  import { addPasskey, passkeyProblem } from '../passkey';
  import { ask, featureOn, session, toast, toastError } from '../state.svelte';
  import { ago } from '../util';
  import Icon from './Icon.svelte';

  let list = $state<Passkey[] | null>(null);
  let adding = $state(false);
  let busy = $state(false);
  let form = $state({ name: '', password: '', code: '' });
  const problem = passkeyProblem();
  const needCode = $derived(!!session.me?.totp?.enabled);

  async function load() {
    try { list = await api.get<Passkey[]>('/v1/auth/passkeys'); } catch (e) { toastError(e); }
  }
  onMount(load);

  function close() {
    adding = false;
    form = { name: '', password: '', code: '' };
  }

  async function add(e: Event) {
    e.preventDefault();
    busy = true;
    try {
      const k = await addPasskey(form.name, form.password, form.code);
      if (!k) {
        form.code = ''; // each code works once
        toast('No passkey was added', 'info');
        return;
      }
      toast(`Passkey ${k.name} added`);
      close();
      await load();
    } catch (err) { toastError(err); } finally { busy = false; }
  }

  async function rename(k: Passkey) {
    const name = await ask({ title: `Rename ${k.name}`, confirm: 'Rename', input: { label: 'New name', value: k.name, required: true } });
    if (!name || name === k.name) return;
    try { await api.patch(`/v1/auth/passkeys/${k.id}`, { name }); await load(); } catch (e) { toastError(e); }
  }

  async function remove(k: Passkey) {
    const ok = await ask({ title: `Remove passkey "${k.name}"?`, message: 'It can no longer sign in to CECI. Your password still works. Delete it from your password manager or device too.', confirm: 'Remove', danger: true });
    if (ok === null) return;
    try {
      await api.del(`/v1/auth/passkeys/${k.id}`);
      toast('Passkey removed');
      await load();
    } catch (e) { toastError(e); }
  }
</script>

{#if featureOn('passkeys') || list?.length}
<div class="card col" style="gap:10px">
  <h2>Passkeys</h2>
  <p class="faint small" style="margin:0">Sign in with your fingerprint, face or PIN instead of a password and code. Works with password managers like Bitwarden, phones, Windows Hello and security keys. Your password keeps working.</p>
  {#each list ?? [] as k (k.id)}
    <div class="row">
      <Icon name="key" size={14} />
      <div style="min-width:0;overflow-wrap:anywhere">
        <b>{k.name}</b> {#if k.synced}<span class="badge" title="Kept in a password manager or cloud account">synced</span>{/if}
        <div class="faint small">{k.last_used_at ? `used ${ago(k.last_used_at)}` : 'not used yet'}{#if k.origin !== location.origin} · only works at {k.origin}{/if}</div>
      </div>
      <button class="btn sm icon right" onclick={() => rename(k)} aria-label="Rename {k.name}" title="Rename"><Icon name="edit" size={13} /></button>
      <button class="btn sm icon danger" onclick={() => remove(k)} aria-label="Remove {k.name}" title="Remove"><Icon name="trash" size={13} /></button>
    </div>
  {/each}
  {#if !featureOn('passkeys')}
    <p class="small" style="margin:0">Passkey sign-in is turned off on this CECI. These cannot sign in until an owner turns it on again.</p>
  {:else if problem}
    <p class="small" style="margin:0">{problem}</p>
  {:else if adding}
    <form class="col" style="gap:8px" onsubmit={add}>
      <label class="field">Name <input class="input" bind:value={form.name} placeholder="Bitwarden, phone, YubiKey…" maxlength="64" required /></label>
      <label class="field">Your password <input class="input" type="password" bind:value={form.password} autocomplete="current-password" required /></label>
      {#if needCode}
        <label class="field">Code from your authenticator app <input class="input mono" bind:value={form.code} autocomplete="one-time-code" placeholder="123456" required /></label>
      {/if}
      <div class="row"><button class="btn primary" disabled={busy}>{busy ? 'Waiting for the browser…' : 'Continue'}</button><button type="button" class="btn ghost" onclick={close}>Cancel</button></div>
    </form>
  {:else if list}
    <button class="btn" class:primary={!list.length} onclick={() => (adding = true)}><Icon name="plus" /> Add a passkey</button>
  {/if}
</div>
{/if}
