<script lang="ts">
  import { api, type CertProfile, type EnrollToken } from '../lib/api';
  import { toast, toastError } from '../lib/state.svelte';
  import { copy } from '../lib/util';
  import { expiresIn } from '../lib/certs';
  import Modal from '../lib/components/Modal.svelte';
  import Icon from '../lib/components/Icon.svelte';

  let {
    services,
    preset = {},
    onclose,
    ondone,
  }: { services: string[]; preset?: { service?: string }; onclose: () => void; ondone: () => void } = $props();

  // svelte-ignore state_referenced_locally
  let f = $state({ service: preset.service ?? services[0] ?? '', cert_name: '', profile: 'client', sans: '', ttl: '', token_ttl: '15m', allow_cidr: '' });
  let busy = $state(false);
  // Short-lived profiles (cert_profiles): hours, renewed by `ceci agent`, with capabilities.
  let shortProfiles = $state<CertProfile[]>([]);
  $effect(() => {
    api.get<{ profiles: CertProfile[] }>('/v1/cert-profiles').then((r) => (shortProfiles = r.profiles.filter((p) => p.short_lived))).catch(() => {});
  });
  const isShort = $derived(f.profile.startsWith('short-'));
  const isClient = $derived(f.profile === 'client' || isShort);
  let res = $state<{ token: string; info: EnrollToken; server: string; ca_fingerprint: string; command: string } | null>(null);

  async function submit(e: Event) {
    e.preventDefault();
    busy = true;
    try {
      res = await api.post('/v1/enroll-tokens', {
        service: f.service,
        cert_name: f.cert_name.trim(),
        profile: f.profile,
        sans: isClient ? [] : f.sans.split(/[\s,]+/).filter(Boolean),
        ttl: isShort ? '' : f.ttl.trim(),
        token_ttl: f.token_ttl.trim(),
        allow_cidr: f.allow_cidr.trim(),
      });
      ondone();
    } catch (err) {
      toastError(err);
    } finally {
      busy = false;
    }
  }

  async function cp(text: string, what: string) {
    toast((await copy(text)) ? `${what} copied` : 'Copy failed', 'info');
  }
</script>

<Modal title={res ? 'Run this on the service host' : 'Enroll a service'} {onclose} width={640}>
  {#if res}
    <div class="col" style="gap:12px">
      <p class="muted" style="margin:0">The command creates a private key on that host, sends only a signing request, and writes
        <code>key.pem cert.pem chain.pem fullchain.pem ca.pem</code> to <code>./tls</code>. The token works once and expires {expiresIn(res.info.expires_at)}.</p>
      <div class="row" style="align-items:flex-start">
        <pre class="code-block grow cmd">{res.command}</pre>
        <button class="btn icon" title="Copy command" onclick={() => cp(res!.command, 'Command')}><Icon name="copy" /></button>
      </div>
      <dl class="kv">
        <dt>CA fingerprint</dt><dd class="mono small">{res.ca_fingerprint}</dd>
        <dt>Identity</dt><dd><code>ceci://svc/{res.info.service}</code> as certificate <b>{res.info.cert_name}</b> ({res.info.params.profile})</dd>
        <dt>Renewal</dt><dd><code>ceci renew --server {res.server} --dir ./tls --if-expiring 30d</code> from cron; it authenticates with the current certificate.</dd>
      </dl>
      <p class="faint small" style="margin:0">The <code>ceci</code> binary is the same file as the server. Copy it to the host, or use your own tooling: POST <code>/v1/enroll</code> with <code>{'{"token": "…", "csr": "-----BEGIN CERTIFICATE REQUEST-----…"}'}</code>.</p>
    </div>
  {:else}
    <form id="enroll" class="form-grid" onsubmit={submit}>
      <p class="full muted small" style="margin:0">Use this when the private key should never leave the service's host. You get a single-use token and a command to run there.</p>
      <label class="field">Service
        <select class="input" bind:value={f.service} required>
          {#each services as s}<option>{s}</option>{/each}
        </select>
        {#if !services.length}<span class="hint">No services yet: <a href="/settings/access">create one</a></span>{/if}
      </label>
      <label class="field">Certificate name <span class="hint">default: the service name</span>
        <input class="input mono" bind:value={f.cert_name} placeholder={f.service || 'billing'} pattern="[A-Za-z0-9][A-Za-z0-9._\-]*" />
      </label>
      <div class="field full">
        <span>Type</span>
        <div class="seg">
          {#each [['client', 'Client (mTLS identity)'], ['server+client', 'Server + client']] as [id, label]}
            <button type="button" class:on={f.profile === id} onclick={() => (f.profile = id)}>{label}</button>
          {/each}
          {#if shortProfiles.length}
            <button type="button" class:on={isShort} onclick={() => (f.profile = shortProfiles.find((p) => p.name === 'short-client-8h')?.name ?? shortProfiles[0].name)}>Short-lived</button>
          {/if}
        </div>
        {#if isShort}<span class="hint">Valid for hours and renewed at half its life by <code>ceci agent</code>; carries the service's capabilities.</span>{/if}
      </div>
      {#if !isClient}
        <label class="field full">DNS names and IPs <input class="input mono" bind:value={f.sans} required placeholder="billing.internal, 10.0.0.12" /></label>
      {/if}
      {#if isShort}
        <label class="field">Certificate valid for
          <select class="input" bind:value={f.profile}>
            {#each shortProfiles as p}<option value={p.name}>{p.ttl}</option>{/each}
          </select>
        </label>
      {:else}
        <label class="field">Certificate valid for <input class="input" bind:value={f.ttl} placeholder="90d" /></label>
      {/if}
      <label class="field">Token valid for <input class="input" bind:value={f.token_ttl} placeholder="15m" /></label>
      <label class="field full">Only from network <span class="hint">optional, e.g. 10.0.0.0/24 or a single IP</span>
        <input class="input mono" bind:value={f.allow_cidr} placeholder="any" />
      </label>
    </form>
  {/if}
  {#snippet footer()}
    {#if res}
      <button class="btn primary" onclick={onclose}>Done</button>
    {:else}
      <button class="btn" onclick={onclose}>Cancel</button>
      <button class="btn primary" form="enroll" disabled={busy || !f.service}>{busy ? 'Creating…' : 'Create token'}</button>
    {/if}
  {/snippet}
</Modal>

<style>
  .cmd { margin: 0; white-space: pre-wrap; word-break: break-all; font-size: 12px; }
</style>
