<script lang="ts">
  import { api, type Cert, type CertProfile, type DownloadLink } from '../lib/api';
  import { toastError } from '../lib/state.svelte';
  import Modal from '../lib/components/Modal.svelte';
  import Icon from '../lib/components/Icon.svelte';
  import DownloadPanel from '../lib/components/DownloadPanel.svelte';

  let {
    services,
    preset = {},
    defaultTTL,
    onclose,
    ondone,
  }: { services: string[]; preset?: { service?: string; profile?: string }; defaultTTL: string; onclose: () => void; ondone: (c: Cert) => void } = $props();

  // svelte-ignore state_referenced_locally
  let f = $state({
    name: '',
    profile: preset.profile ?? (preset.service ? 'client' : 'server'),
    service: preset.service ?? '',
    sans: '',
    ttl: '',
    key_type: 'ecdsa-p256',
    keep_key: !(preset.service || preset.profile === 'client'),
    auto_renew: false,
    notes: '',
  });
  let nameTouched = $state(false);
  let busy = $state(false);
  let result = $state<(Cert & { download?: DownloadLink }) | null>(null);

  const profiles = [
    { id: 'server', label: 'Server', hint: 'HTTPS for a service (nginx, Node, Go…). Needs DNS names or IPs.' },
    { id: 'client', label: 'Client', hint: 'Identity for a service calling CECI or other services over mTLS.' },
    { id: 'server+client', label: 'Both', hint: 'A service that serves TLS and also calls others with mTLS.' },
    { id: 'short', label: 'Short-lived', hint: 'A client identity valid for hours that also carries what the service may do (its capabilities), for services that check them offline. Renew it with ceci agent.' },
  ];

  // Short-lived profiles come from the server (cert_profiles).
  let shortProfiles = $state<CertProfile[]>([]);
  let shortProfile = $state('short-client-8h');
  $effect(() => {
    api.get<{ profiles: CertProfile[] }>('/v1/cert-profiles').then((r) => {
      shortProfiles = r.profiles.filter((p) => p.short_lived);
      if (shortProfiles.length && !shortProfiles.some((p) => p.name === shortProfile)) shortProfile = shortProfiles[0].name;
    }).catch(() => {});
  });
  const isShort = $derived(f.profile === 'short');
  const isClient = $derived(f.profile === 'client' || isShort);

  const suggested = $derived.by(() => {
    if (f.service) return f.profile === 'server' ? `${f.service}-tls` : `${f.service}-${isShort ? 'short' : isClient ? 'client' : 'mtls'}`;
    const first = f.sans.split(/[\s,]+/).find(Boolean);
    return first ? first.replace(/^\*\./, 'wildcard.').replace(/[^A-Za-z0-9._-]/g, '-') : '';
  });
  $effect(() => {
    if (!nameTouched) f.name = suggested;
  });
  $effect(() => {
    if (!f.keep_key) f.auto_renew = false;
  });

  function pickProfile(p: string) {
    f.profile = p;
    if (!f.service && p !== 'client' && p !== 'short') f.keep_key = true;
  }

  async function submit(e: Event) {
    e.preventDefault();
    busy = true;
    try {
      result = await api.post('/v1/certs/issue', {
        name: f.name.trim(),
        profile: isShort ? shortProfile : f.profile,
        service: f.service,
        sans: isClient ? [] : f.sans.split(/[\s,]+/).filter(Boolean),
        ttl: isShort ? '' : f.ttl.trim(),
        key_type: f.key_type,
        keep_key: f.keep_key,
        auto_renew: f.auto_renew,
        notes: f.notes,
      });
    } catch (err) {
      toastError(err);
    } finally {
      busy = false;
    }
  }
</script>

<Modal title={result ? `Issued ${result.name}` : 'Issue certificate'} {onclose} width={600}>
  {#if result}
    <div class="col" style="gap:14px">
      <p class="muted" style="margin:0">Signed by CECI's intermediate CA, valid until <b>{new Date(result.not_after).toLocaleDateString()}</b>.
        {#if result.service}It identifies the service <b>{result.service}</b> (<code>ceci://svc/{result.service}</code>) when it connects to CECI over mTLS.{/if}</p>
      {#if result.download}<DownloadPanel link={result.download} name={result.name} keepKey={result.keep_key} />{/if}
    </div>
  {:else}
    <form id="issue" class="form-grid" onsubmit={submit}>
      <div class="field full">
        <span>Type</span>
        <div class="seg">
          {#each profiles as p}<button type="button" class:on={f.profile === p.id} onclick={() => pickProfile(p.id)}>{p.label}</button>{/each}
        </div>
        <span class="hint">{profiles.find((p) => p.id === f.profile)?.hint}</span>
      </div>
      <label class="field">Service <span class="hint">{f.profile === 'server' ? 'optional' : 'whose identity this is'}</span>
        <select class="input" bind:value={f.service} required={isClient}>
          <option value="">{isClient ? 'choose…' : '— none —'}</option>
          {#each services as s}<option>{s}</option>{/each}
        </select>
        {#if !services.length}<span class="hint">No services yet: <a href="/settings/access">create one</a></span>{/if}
      </label>
      <label class="field">Name
        <input class="input mono" bind:value={f.name} oninput={() => (nameTouched = true)} required pattern="[A-Za-z0-9][A-Za-z0-9._\-]*" placeholder="api-gateway" />
      </label>
      {#if !isClient}
        <label class="field full">DNS names and IPs
          <textarea class="input mono" rows="2" bind:value={f.sans} required={f.profile === 'server'} placeholder="api.internal, localhost, 10.0.0.5"></textarea>
          <span class="hint">Comma or newline separated. Wildcards like *.svc.internal are allowed.</span>
        </label>
      {/if}
      {#if isShort}
        <label class="field">Valid for
          <select class="input" bind:value={shortProfile}>
            {#each shortProfiles as p}<option value={p.name}>{p.ttl} ({p.name})</option>{/each}
          </select>
          <span class="hint">Renewed at half its life. The capabilities are a snapshot of the service's access when issued.</span>
        </label>
      {:else}
        <label class="field">Valid for
          <input class="input" bind:value={f.ttl} placeholder={defaultTTL || '90d'} />
          <span class="hint">e.g. 30d, 90d, 365d, 24h</span>
        </label>
      {/if}
      <label class="field">Key type
        <select class="input" bind:value={f.key_type}>
          <option value="ecdsa-p256">ECDSA P-256 (recommended)</option>
          <option value="ecdsa-p384">ECDSA P-384</option>
          <option value="rsa-2048">RSA 2048 (legacy clients)</option>
          <option value="rsa-4096">RSA 4096</option>
        </select>
      </label>
      <div class="field full opts">
        <label class="check"><input type="checkbox" bind:checked={f.keep_key} /> Keep private key on CECI (encrypted)</label>
        <span class="hint">Needed to write the certificate to files for local services, to auto-renew and to download it again. Off: the key exists only in the one-time download.</span>
        <label class="check" class:dim={!f.keep_key}><input type="checkbox" bind:checked={f.auto_renew} disabled={!f.keep_key} /> Renew automatically at {isShort ? 'half' : '2/3'} of its lifetime</label>
      </div>
      <label class="field full">Notes <input class="input" bind:value={f.notes} placeholder="optional" /></label>
    </form>
  {/if}
  {#snippet footer()}
    {#if result}
      <button class="btn" onclick={onclose}>Close</button>
      <button class="btn primary" onclick={() => ondone(result!)}>Open certificate <Icon name="chevron" size={14} /></button>
    {:else}
      <button class="btn" onclick={onclose}>Cancel</button>
      <button class="btn primary" form="issue" disabled={busy}>{busy ? 'Issuing…' : 'Issue'}</button>
    {/if}
  {/snippet}
</Modal>

<style>
  .opts { gap: 6px; }
  .dim { opacity: .5; }
</style>
