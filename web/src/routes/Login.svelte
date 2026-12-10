<script lang="ts">
  import { api, type Me } from '../lib/api';
  import { setMe } from '../lib/state.svelte';

  let { onlogin }: { onlogin: () => void } = $props();
  let username = $state('');
  let password = $state('');
  let error = $state('');
  let busy = $state(false);

  async function submit(e: Event) {
    e.preventDefault();
    busy = true;
    error = '';
    try {
      setMe(await api.post<Me>('/v1/auth/login', { username, password }));
      onlogin();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }
</script>

<div class="wrap">
  <form class="card box" onsubmit={submit}>
    <div class="row" style="gap:12px;margin-bottom:6px">
      <img src="/favicon.svg" alt="" width="36" height="36" />
      <div>
        <h1>CECI</h1>
        <div class="faint small">Certificates · Environments · Collections</div>
      </div>
    </div>
    <label class="field">Username <input class="input" bind:value={username} autocomplete="username" required /></label>
    <label class="field">Password <input class="input" type="password" bind:value={password} autocomplete="current-password" required /></label>
    {#if error}<div class="badge err" style="height:auto;padding:6px 10px;border-radius:8px">{error}</div>{/if}
    <button class="btn primary" style="justify-content:center;height:36px" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
    <p class="faint small" style="margin:4px 0 0">
      First run? The generated password is in <code>data/initial-admin-password</code> or was printed by <code>ceci init</code>.
    </p>
  </form>
</div>

<style>
  .wrap { min-height: 100vh; display: grid; place-items: center; padding: 20px;
    background: radial-gradient(1200px 600px at 50% -10%, color-mix(in srgb, var(--accent) 18%, transparent), transparent); }
  .box { width: min(380px, 100%); display: flex; flex-direction: column; gap: 14px; padding: 26px; box-shadow: var(--shadow); }
</style>
