<script lang="ts">
  import { onMount } from 'svelte';
  import type { DownloadLink } from '../api';
  import { copy } from '../util';
  import { toast } from '../state.svelte';
  import { fetchFile } from '../certs';
  import Icon from './Icon.svelte';

  let { link, name, keepKey }: { link: DownloadLink; name: string; keepKey: boolean } = $props();
  let now = $state(Date.now());
  let used = $state(false);
  onMount(() => {
    const t = setInterval(() => (now = Date.now()), 1000);
    return () => clearInterval(t);
  });
  const left = $derived(Math.max(0, Math.floor((link.expires_at - now) / 1000)));
  const url = $derived(location.origin + link.path);
  const curl = $derived(`curl -fo ${name}.zip '${url}'`);

  function get() {
    fetchFile(link.path);
    used = true;
  }
</script>

<div class="dl">
  <div class="row">
    <span class="ic"><Icon name="download" size={18} /></span>
    <div class="grow col" style="gap:2px">
      <b>Bundle ready: {name}.zip</b>
      <span class="faint small">cert, key, chain, CA, PKCS#12, README and connection examples</span>
    </div>
  </div>
  {#if left > 0}
    <div class="row">
      <button class="btn primary" onclick={get} disabled={used}><Icon name="download" /> {used ? 'Downloaded' : 'Download zip'}</button>
      <span class="faint small">One-time link · {used ? 'used' : `expires in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}`}</span>
    </div>
    {#if !used}
      <div class="field">
        <span class="small faint">Or download it directly on the service host (works once):</span>
        <div class="row">
          <pre class="code-block grow" style="margin:0">{curl}</pre>
          <button class="btn icon" title="Copy" onclick={async () => toast((await copy(curl)) ? 'Command copied' : 'Copy failed', 'info')}><Icon name="copy" /></button>
        </div>
      </div>
    {/if}
  {:else}
    <div class="badge warn">The link expired. Create a new one from the certificate page{keepKey ? '' : ' (renew it if the key was dropped)'}.</div>
  {/if}
  {#if !keepKey}
    <p class="faint small" style="margin:0"><Icon name="key" size={12} /> CECI forgets the private key after this download (or when the link expires). You can change that with “Keep private key”.</p>
  {/if}
</div>

<style>
  .dl { display: flex; flex-direction: column; gap: 12px; padding: 14px; border: 1px solid color-mix(in srgb, var(--ok) 40%, var(--line)); border-radius: var(--radius); background: color-mix(in srgb, var(--ok) 6%, transparent); }
  .ic { width: 34px; height: 34px; border-radius: 9px; display: grid; place-items: center; color: var(--ok); background: color-mix(in srgb, var(--ok) 15%, transparent); }
  pre { white-space: pre-wrap; word-break: break-all; font-size: 12px; }
</style>
