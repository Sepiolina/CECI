<script lang="ts">
  import { onMount } from 'svelte';
  import qrcode from 'qrcode-generator';
  import { api } from '../api';
  import { ask, toast, toastError } from '../state.svelte';
  import { copy } from '../util';

  let { ondone }: { ondone?: () => void } = $props();

  let status = $state<{ enabled: boolean; required: boolean; recovery_left: number } | null>(null);
  let step = $state<'idle' | 'password' | 'scan' | 'codes' | 'disable'>('idle');
  let password = $state('');
  let code = $state('');
  let setup = $state<{ secret: string; uri: string; qr: string } | null>(null);
  let codes = $state<string[]>([]);
  let busy = $state(false);

  async function load() {
    try { status = await api.get('/v1/auth/totp'); } catch (e) { toastError(e); }
  }
  onMount(load);

  async function run(fn: () => Promise<void>) {
    busy = true;
    try { await fn(); } catch (e) { toastError(e); } finally { busy = false; }
  }

  const start = (e: Event) => { e.preventDefault(); run(async () => {
    const r = await api.post<{ secret: string; uri: string }>('/v1/auth/totp/setup', { password });
    const q = qrcode(0, 'M');
    q.addData(r.uri);
    q.make();
    setup = { ...r, qr: q.createDataURL(5, 2) };
    password = '';
    step = 'scan';
  }); };

  const enable = (e: Event) => { e.preventDefault(); run(async () => {
    const r = await api.post<{ recovery_codes: string[] }>('/v1/auth/totp/enable', { code });
    codes = r.recovery_codes;
    code = '';
    setup = null;
    step = 'codes';
    await load();
  }); };

  const disable = (e: Event) => { e.preventDefault(); run(async () => {
    await api.post('/v1/auth/totp/disable', { password, code });
    password = code = '';
    step = 'idle';
    toast('Two-factor sign-in is off');
    await load();
  }); };

  const newCodes = () => run(async () => {
    const c = await ask({
      title: 'New recovery codes',
      message: 'The old recovery codes stop working.',
      confirm: 'Make new codes',
      input: { label: 'A code from your authenticator app', placeholder: '123456', required: true },
    });
    if (!c) return;
    codes = (await api.post<{ recovery_codes: string[] }>('/v1/auth/totp/recovery-codes', { code: c })).recovery_codes;
    step = 'codes';
    await load();
  });
</script>

<div class="col" style="gap:10px">
  <h2>Two-factor sign-in</h2>
  {#if !status}
    <p class="faint">Loading…</p>
  {:else if step === 'codes'}
    <p><b>Save these recovery codes</b> somewhere safe (a password manager). Each works once if you lose your phone. They are not shown again.</p>
    <pre class="code-block">{codes.join('\n')}</pre>
    <div class="row">
      <button class="btn" onclick={async () => toast((await copy(codes.join('\n'))) ? 'Copied' : 'Copy failed', 'info')}>Copy</button>
      <button class="btn primary right" onclick={() => { step = 'idle'; codes = []; ondone?.(); }}>I saved them</button>
    </div>
  {:else if step === 'scan' && setup}
    <p>Scan this with an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, Aegis…), then type the code it shows.</p>
    <img src={setup.qr} alt="QR code for the authenticator app" width="200" height="200" style="image-rendering:pixelated;background:#fff;padding:6px;border-radius:8px" />
    <p class="faint small">Cannot scan? Enter this key by hand: <code>{setup.secret}</code></p>
    <form class="row" onsubmit={enable}>
      <input class="input mono" style="width:120px" bind:value={code} inputmode="numeric" autocomplete="one-time-code" placeholder="123456" aria-label="Code from the app" required />
      <button class="btn primary" disabled={busy}>Turn on</button>
      <button type="button" class="btn ghost" onclick={() => { step = 'idle'; setup = null; }}>Cancel</button>
    </form>
  {:else if status.enabled}
    <p><span class="badge ok">on</span> Signing in needs a code from your app. {status.recovery_left} recovery code{status.recovery_left === 1 ? '' : 's'} left.</p>
    {#if step === 'disable'}
      <form class="col" style="gap:8px" onsubmit={disable}>
        <input class="input" type="password" bind:value={password} placeholder="Password" aria-label="Password" autocomplete="current-password" required />
        <input class="input mono" bind:value={code} placeholder="Code from the app" aria-label="Code from the app" autocomplete="one-time-code" required />
        <div class="row"><button class="btn danger" disabled={busy}>Turn off</button><button type="button" class="btn ghost" onclick={() => (step = 'idle')}>Cancel</button></div>
      </form>
    {:else}
      <div class="row">
        <button class="btn" onclick={newCodes} disabled={busy}>New recovery codes</button>
        {#if !status.required}<button class="btn" onclick={() => (step = 'disable')}>Turn off</button>{/if}
      </div>
    {/if}
  {:else if step === 'password'}
    <form class="col" style="gap:8px" onsubmit={start}>
      <input class="input" type="password" bind:value={password} placeholder="Your password" aria-label="Your password" autocomplete="current-password" required />
      <div class="row"><button class="btn primary" disabled={busy}>Continue</button><button type="button" class="btn ghost" onclick={() => (step = 'idle')}>Cancel</button></div>
    </form>
  {:else}
    <p class="faint small">{status.required ? 'Required on this CECI.' : 'Optional.'} After your password, CECI also asks for a code from an app on your phone, so a stolen password alone is not enough.</p>
    <button class="btn primary" onclick={() => (step = 'password')}>Set up</button>
  {/if}
</div>
