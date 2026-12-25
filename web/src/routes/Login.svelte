<script lang="ts">
  import { onMount } from 'svelte';
  import { api, ApiError, type Me } from '../lib/api';
  import Icon from '../lib/components/Icon.svelte';
  import { passkeyProblem, signInWithPasskey } from '../lib/passkey';
  import { setMe } from '../lib/state.svelte';

  let { onlogin }: { onlogin: () => void } = $props();
  let username = $state('');
  let password = $state('');
  let totp = $state('');
  let needCode = $state(false);
  let error = $state('');
  let busy = $state(false);
  let methods = $state<{ local: boolean; oidc: { name: string; start: string } | null; passkeys: boolean }>({ local: true, oidc: null, passkeys: false });
  let showPassword = $state(true);

  onMount(() => {
    const sso = new URLSearchParams(location.search).get('sso_error');
    if (sso) error = sso;
    api.get<typeof methods>('/v1/auth/methods').then((m) => {
      methods = m;
      showPassword = m.local || !m.oidc;
    }, () => {});
  });

  async function passkey() {
    busy = true;
    error = '';
    try {
      const me = await signInWithPasskey();
      if (!me) return; // cancelled
      setMe(me);
      onlogin();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function submit(e: Event) {
    e.preventDefault();
    busy = true;
    error = '';
    try {
      setMe(await api.post<Me>('/v1/auth/login', needCode ? { username, password, totp } : { username, password }));
      onlogin();
    } catch (err) {
      if (err instanceof ApiError && err.body?.totp_required) {
        error = needCode ? err.message : '';
        needCode = true;
        totp = '';
        return;
      }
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
    {#if methods.oidc}
      <a class="btn primary" style="justify-content:center;height:36px" href={methods.oidc.start}>Sign in with {methods.oidc.name}</a>
    {/if}
    {#if error}<div class="badge err" style="height:auto;padding:6px 10px;border-radius:8px">{error}</div>{/if}
    {#if showPassword}
      {#if methods.oidc}<div class="faint small" style="text-align:center">{methods.local ? 'or with a CECI password' : 'Owner break-glass sign-in'}</div>{/if}
      <label class="field">Username <input class="input" bind:value={username} autocomplete="username" required /></label>
      <label class="field">Password <input class="input" type="password" bind:value={password} autocomplete="current-password" required /></label>
      {#if needCode}
        <!-- svelte-ignore a11y_autofocus -->
        <label class="field">Code from your authenticator app <input class="input mono" bind:value={totp} inputmode="numeric" autocomplete="one-time-code" placeholder="123456 or a recovery code" required autofocus /></label>
      {/if}
      <button class={methods.oidc ? 'btn' : 'btn primary'} style="justify-content:center;height:36px" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
      {#if methods.passkeys && !passkeyProblem()}
        <button type="button" class="btn" style="justify-content:center;height:36px" disabled={busy} onclick={passkey}><Icon name="key" /> Sign in with a passkey</button>
      {/if}
      {#if !methods.oidc}
        <p class="faint small" style="margin:4px 0 0">
          First run? The generated password is in <code>data/initial-admin-password</code> or was printed by <code>ceci init</code>.
        </p>
      {/if}
    {:else}
      <button type="button" class="btn ghost sm" onclick={() => (showPassword = true)}>Owner sign-in with a password</button>
    {/if}
  </form>
</div>

<style>
  .wrap { min-height: 100vh; display: grid; place-items: center; padding: 20px;
    background: radial-gradient(1200px 600px at 50% -10%, color-mix(in srgb, var(--accent) 18%, transparent), transparent); }
  .box { width: min(380px, 100%); display: flex; flex-direction: column; gap: 14px; padding: 26px; box-shadow: var(--shadow); }
</style>
