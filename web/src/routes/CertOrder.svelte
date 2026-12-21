<script lang="ts">
  import { untrack } from 'svelte';
  import { api, type AcmeOrder, type Cert } from '../lib/api';
  import { ctWarning, followOrder, type OrderResult } from '../lib/acme';
  import { toastError } from '../lib/state.svelte';
  import { copy } from '../lib/util';
  import Modal from '../lib/components/Modal.svelte';
  import Icon from '../lib/components/Icon.svelte';
  import AcmeFields from '../lib/components/AcmeFields.svelte';

  // Orders a public certificate, or (convert) replaces an imported one with it.
  let {
    services = [],
    convert = null,
    onclose,
    ondone,
  }: { services?: string[]; convert?: Cert | null; onclose: () => void; ondone: (c: Cert | null) => void } = $props();

  let f = $state({ name: '', names: '', account: '', solver: '', profile: '', key_type: 'ecdsa-p256', service: '', auto_renew: true, key_on_host: false });
  let nameTouched = $state(false);
  let ready = $state(false);
  let running = $state<AcmeOrder | null>(null);
  let busy = $state(false);
  let failed = $state('');
  let waiting = $state<AcmeOrder | null>(null); // key_on_host: the host has to act now

  const list = $derived(f.names.split(/[\s,]+/).filter(Boolean));
  $effect(() => {
    const first = list[0] ?? '';
    untrack(() => {
      if (!nameTouched) f.name = first.replace(/^\*\./, 'wildcard.').replace(/[^A-Za-z0-9._-]/g, '-').slice(0, 64);
    });
  });
  const agentYaml = $derived(`certs:\n  - name: ${waiting?.cert_name}\n    dir: /etc/ssl/${waiting?.cert_name}\n    acme: true\n    reload: systemctl reload nginx`);

  async function submit(e: Event) {
    e.preventDefault();
    busy = true;
    failed = '';
    try {
      const how = { account: f.account, solver: f.solver, profile: f.profile.trim(), auto_renew: f.auto_renew };
      const r = await followOrder(
        () => convert
          ? api.post<OrderResult>(`/v1/certs/${encodeURIComponent(convert.name)}/convert-acme?wait=30s`, how)
          : api.post<OrderResult>('/v1/certs/acme?wait=30s', { ...how, name: f.name.trim(), names: list, key_type: f.key_type, service: f.service, key_on_host: f.key_on_host }),
        (o) => (running = o),
      );
      if (r.order.status === 'awaiting_csr') waiting = r.order;
      else if (r.cert) ondone(r.cert);
      else failed = r.order.problem || 'The CA refused the order.';
    } catch (err) {
      toastError(err);
    } finally {
      busy = false;
      running = null;
    }
  }
</script>

<Modal title={waiting ? `Finish ${waiting.cert_name} on its host` : convert ? `Convert ${convert.name} to ACME` : 'Order a public certificate'} onclose={waiting ? () => ondone(null) : onclose} width={620}>
  {#if waiting}
    <div class="col" style="gap:12px">
      <p class="muted" style="margin:0">CECI waits up to 7 days for a host of <b>{f.service}</b> to make the key and ask for the certificate. Add this to <code>agent.yaml</code> there and restart <code>ceci agent</code>:</p>
      <div class="row" style="align-items:flex-start">
        <pre class="code-block grow" style="margin:0">{agentYaml}</pre>
        <button class="btn icon" title="Copy" onclick={() => copy(agentYaml)}><Icon name="copy" /></button>
      </div>
    </div>
  {:else}
    <form id="order" class="form-grid" onsubmit={submit}>
      {#if failed}<div class="full failed" role="alert" {@attach (el: HTMLElement) => el.scrollIntoView({ block: 'nearest' })}><b>The order failed.</b> {failed}</div>{/if}
      {#if convert}
        <p class="full muted" style="margin:0">CECI orders a new certificate for <b class="mono">{convert.info.dns.join(', ')}</b> and puts it in the place of the imported one, with its file locations and notes. Until then nothing changes.</p>
      {:else}
        <label class="field full">DNS names
          <textarea class="input mono" rows="2" bind:value={f.names} required placeholder="shop.example.com, www.shop.example.com"></textarea>
          <span class="hint">Comma or newline separated. Wildcards such as *.example.com need a DNS solver.</span>
        </label>
      {/if}
      <p class="full note"><Icon name="alert" size={14} /> <span>{ctWarning}</span></p>
      <AcmeFields bind:account={f.account} bind:solver={f.solver} bind:profile={f.profile} bind:ready />
      {#if !convert}
        <label class="field">Name in CECI
          <input class="input mono" bind:value={f.name} oninput={() => (nameTouched = true)} required pattern="[A-Za-z0-9][A-Za-z0-9._\-]*" />
        </label>
        <label class="field">Service
          <select class="input" bind:value={f.service} required={f.key_on_host}>
            <option value="">{f.key_on_host ? 'whose host makes the key…' : 'none'}</option>
            {#each services as s}<option>{s}</option>{/each}
          </select>
        </label>
        <label class="field">Key type
          <select class="input" bind:value={f.key_type}>
            <option value="ecdsa-p256">ECDSA P-256 (recommended)</option>
            <option value="ecdsa-p384">ECDSA P-384</option>
            <option value="rsa-2048">RSA 2048 (legacy clients)</option>
            <option value="rsa-4096">RSA 4096</option>
          </select>
        </label>
        <div class="full col" style="gap:4px">
          <label class="check"><input type="checkbox" bind:checked={f.key_on_host} /> Keep the private key on the service's host</label>
          <span class="faint small">CECI never holds the key. <code>ceci agent</code> on the host makes it, and renews the certificate.</span>
        </div>
      {/if}
      {#if !f.key_on_host}
        <label class="check full"><input type="checkbox" bind:checked={f.auto_renew} /> Renew automatically when the CA suggests it</label>
      {/if}
      {#if running}<p class="full muted" style="margin:0" role="status">The CA is checking the names. DNS changes can take a few minutes. You can close this; the order goes on.</p>{/if}
    </form>
  {/if}
  {#snippet footer()}
    {#if waiting}
      <button class="btn primary" onclick={() => ondone(null)}>Done</button>
    {:else}
      <button class="btn" onclick={onclose}>{running ? 'Close' : 'Cancel'}</button>
      <button class="btn primary" form="order" disabled={busy || !ready}>{busy ? 'Ordering…' : failed ? 'Try again' : convert ? 'Convert' : 'Order'}</button>
    {/if}
  {/snippet}
</Modal>

<style>
  .note { display: flex; gap: 8px; align-items: flex-start; margin: 0; font-size: 12.5px; color: var(--warn); }
  .note :global(svg) { flex: none; margin-top: 2px; }
  .failed { padding: 10px 12px; border-radius: var(--radius); font-size: 13px; color: var(--err); background: color-mix(in srgb, var(--err) 10%, transparent); overflow-wrap: anywhere; }
</style>
