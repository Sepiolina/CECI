<script lang="ts">
  import { api, type Cert } from '../lib/api';
  import { toastError } from '../lib/state.svelte';
  import Modal from '../lib/components/Modal.svelte';
  import Icon from '../lib/components/Icon.svelte';

  // Used for new imports and for replacing an imported certificate (replace = its name).
  let {
    services = [],
    replace = '',
    onclose,
    ondone,
  }: { services?: string[]; replace?: string; onclose: () => void; ondone: (c: Cert) => void } = $props();

  let pemText = $state('');
  let p12 = $state(''); // base64
  let p12Name = $state('');
  let password = $state('');
  let name = $state('');
  let service = $state('');
  let notes = $state('');
  let busy = $state(false);
  let drag = $state(false);
  let fileNames = $state<string[]>([]);

  function isText(buf: ArrayBuffer) {
    return new TextDecoder().decode(buf.slice(0, 2048)).includes('-----BEGIN');
  }
  function b64(buf: ArrayBuffer) {
    let s = '';
    const b = new Uint8Array(buf);
    for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s);
  }

  async function addFiles(files: FileList | null) {
    if (!files) return;
    for (const file of Array.from(files)) {
      const buf = await file.arrayBuffer();
      if (isText(buf)) {
        pemText = (pemText.trim() ? pemText.trim() + '\n' : '') + new TextDecoder().decode(buf).trim() + '\n';
      } else {
        p12 = b64(buf);
        p12Name = file.name;
      }
      fileNames = [...fileNames, file.name];
    }
  }

  async function submit(e: Event) {
    e.preventDefault();
    busy = true;
    try {
      const body = { name: name.trim(), pem: p12 ? '' : pemText, p12, password, service, notes };
      const c = replace
        ? await api.put<Cert>(`/v1/certs/${encodeURIComponent(replace)}/import`, { pem: body.pem, p12, password })
        : await api.post<Cert>('/v1/certs/import', body);
      ondone(c);
    } catch (err) {
      toastError(err);
    } finally {
      busy = false;
    }
  }
</script>

<Modal title={replace ? `Replace ${replace}` : 'Import certificate'} {onclose} width={600}>
  <form id="import" class="col" style="gap:12px" onsubmit={submit}>
    <!-- svelte-ignore a11y_no_static_element_interactions -->
    <label class="drop" class:drag
      ondragover={(e) => { e.preventDefault(); drag = true; }}
      ondragleave={() => (drag = false)}
      ondrop={(e) => { e.preventDefault(); drag = false; addFiles(e.dataTransfer?.files ?? null); }}>
      <Icon name="upload" size={20} />
      <span><b>Drop files</b> or click to choose: .pem .crt .cer .key .p12 .pfx</span>
      <span class="faint small">{fileNames.length ? fileNames.join(', ') : 'Certificate, chain and (optionally) the private key, in one file or several'}</span>
      <input type="file" multiple accept=".pem,.crt,.cer,.key,.p12,.pfx,.txt" onchange={(e) => addFiles((e.currentTarget as HTMLInputElement).files)} hidden />
    </label>
    {#if p12}
      <label class="field">Password for {p12Name}
        <input class="input" type="password" bind:value={password} autocomplete="off" />
      </label>
    {:else}
      <label class="field">…or paste PEM
        <textarea class="input mono" rows="7" bind:value={pemText} placeholder="-----BEGIN CERTIFICATE-----&#10;…&#10;-----END CERTIFICATE-----" spellcheck="false"></textarea>
      </label>
    {/if}
    {#if !replace}
      <div class="form-grid">
        <label class="field">Name <span class="hint">default: the certificate's common name</span>
          <input class="input mono" bind:value={name} pattern="[A-Za-z0-9][A-Za-z0-9._\-]*" placeholder="www.example.com" />
        </label>
        <label class="field">Service <span class="hint">optional</span>
          <select class="input" bind:value={service}><option value="">— none —</option>{#each services as s}<option>{s}</option>{/each}</select>
        </label>
        <label class="field full">Notes <input class="input" bind:value={notes} placeholder="e.g. renewed by certbot on web-1" /></label>
      </div>
    {/if}
    <p class="faint small" style="margin:0">Without a private key CECI only tracks the expiry. With the key (stored encrypted) it can also write the files for local services.{#if replace} If you upload only the certificate, the stored key is kept when it still matches.{/if}</p>
  </form>
  {#snippet footer()}
    <button class="btn" onclick={onclose}>Cancel</button>
    <button class="btn primary" form="import" disabled={busy || (!pemText.trim() && !p12)}>{busy ? 'Importing…' : replace ? 'Replace' : 'Import'}</button>
  {/snippet}
</Modal>

<style>
  .drop {
    display: flex; flex-direction: column; align-items: center; gap: 4px; padding: 18px; cursor: pointer; text-align: center;
    border: 1.5px dashed var(--line-2, var(--line)); border-radius: var(--radius); color: var(--text-2);
  }
  .drop:hover, .drop.drag { border-color: var(--accent); background: color-mix(in srgb, var(--accent) 7%, transparent); }
</style>
