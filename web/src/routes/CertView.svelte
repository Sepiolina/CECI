<script lang="ts">
  import { onMount } from 'svelte';
  import { api, ApiError, enc, type AcmeOrder, type AcmeRenewal, type AuditEvent, type CertBinding, type CertDetail, type DownloadLink, type PKIInfo, scoped } from '../lib/api';
  import { link, navigate } from '../lib/router.svelte';
  import { ask, can, featureOn, toast, toastError } from '../lib/state.svelte';
  import { ago, copy, download, stamp } from '../lib/util';
  import { colonHex, date, expiresIn, fetchFile, profileLabel, statusClass, statusLabel, used } from '../lib/certs';
  import Icon from '../lib/components/Icon.svelte';
  import Switch from '../lib/components/Switch.svelte';
  import Modal from '../lib/components/Modal.svelte';
  import DownloadPanel from '../lib/components/DownloadPanel.svelte';
  import CertImport from './CertImport.svelte';
  import CertOrder from './CertOrder.svelte';
  import { followOrder, orderKind, orderStatus, type OrderResult } from '../lib/acme';

  let { name }: { name: string } = $props();

  let c = $state<CertDetail | null>(null);
  let pki = $state<PKIInfo | null>(null);
  let events = $state<AuditEvent[]>([]);
  let fresh = $state<{ link: DownloadLink; title: string } | null>(null);
  let replacing = $state(false);
  let converting = $state(false);
  let renewing = $state(false);
  let acme = $state<{ orders: AcmeOrder[]; renewal?: AcmeRenewal } | null>(null);
  let showPem = $state(false);
  let notes = $state('');
  let editingNotes = $state(false);
  let snippet = $state('');
  // binding editor
  let bf = $state<{ id: number; dir: string; owner: string; group: string; key_mode: string; reload: string } | null>(null);
  let applying = $state(0);

  const admin = $derived(can('admin'));
  const owner = $derived(can('owner'));
  const res = $derived(`cert/${name}`);

  async function load() {
    try {
      c = await api.get<CertDetail>(`/v1/certs/${enc(name)}`);
      notes = c.notes;
      if (c.source === 'acme' || c.source === 'imported') api.get(`/v1/certs/${enc(name)}/acme`).then((r) => (acme = r), () => {});
    } catch (e) {
      toastError(e);
      navigate('/certificates', true);
      return;
    }
    if (can('audit')) {
      api.get<AuditEvent[]>(`/v1/audit?resource=${enc(res)}&limit=8`).then((r) => (events = r), () => {});
    }
  }

  onMount(() => {
    load();
    api.get<PKIInfo>('/v1/pki').then((p) => (pki = p), () => {});
  });

  const isCA = $derived(c?.source === 'ca');
  const renewable = $derived(!!c && (c.source === 'issued' || c.source === 'acme') && !c.params.enrolled);
  const atCA = $derived(!!c && c.source === 'acme' && !c.revoked_at && c.not_after > Date.now());
  const leftDays = $derived(c ? Math.floor((c.not_after - Date.now()) / 86_400_000) : 0);

  async function getBundle() {
    try {
      const l = await api.post<DownloadLink>(`/v1/certs/${enc(name)}/download-link`);
      fetchFile(l.path);
      toast('Bundle downloaded (the link was single-use)', 'info');
      load();
    } catch (e) {
      toastError(e);
    }
  }

  async function renew() {
    if (!c) return;
    const msg = c.bindings
      ? `A new key and certificate are issued and written to ${c.bindings} bound location(s); reload commands run.`
      : c.keep_key
        ? 'A new key and certificate are issued. Download the new bundle afterwards.'
        : 'A new key and certificate are issued; you get a one-time download link.';
    if ((await ask({ title: `Renew ${c.name}?`, message: msg + ' The current certificate stays valid until it expires.', confirm: 'Renew' })) === null) return;
    if (c.source === 'acme') return renewACME();
    try {
      const r = await api.post<CertDetail & { download?: DownloadLink }>(`/v1/certs/${enc(name)}/renew`);
      if (r.download) fresh = { link: r.download, title: `Renewed ${c.name}` };
      else toast(`Renewed; valid until ${date(r.not_after)}`);
      load();
    } catch (e) {
      toastError(e);
    }
  }

  async function renewACME() {
    renewing = true;
    try {
      const r = await followOrder(() => api.post<OrderResult>(`/v1/certs/${enc(name)}/renew?wait=30s`));
      if (r.cert) toast(`Renewed; valid until ${date(r.cert.not_after)}`);
      else toast(`The renewal failed: ${r.order.problem}`, 'err');
      load();
    } catch (e) {
      toastError(e);
    } finally {
      renewing = false;
    }
  }

  /** Runs fn; when the public CA does not revoke, offers to go on in CECI only. */
  async function withCA(fn: (localOnly: boolean) => Promise<unknown>, what: string): Promise<boolean> {
    try {
      await fn(false);
      return true;
    } catch (e) {
      if (!atCA || !(e instanceof ApiError) || e.status !== 502) throw e;
      const go = await ask({
        title: 'The CA did not revoke it',
        message: `${e.message.replace(/^the CA did not revoke [^:]*: /, '').replace(/\. Nothing was changed.*$/, '')}. Nothing was changed. Going on without the CA means browsers keep trusting the certificate until it expires.`,
        danger: true,
        confirm: `${what} in CECI only`,
      });
      if (go === null) return false;
      await fn(true);
      return true;
    }
  }

  async function revoke() {
    const reason = await ask({
      title: `Revoke ${name}?`,
      message: c?.source === 'issued'
        ? 'CECI rejects it for mTLS immediately and lists it in the CRL. This cannot be undone; renewing issues a new certificate.'
        : c?.source === 'acme'
        ? 'The CA that issued it revokes it, and CECI stops renewing it. This cannot be undone.'
        : 'Marks the imported certificate as revoked in CECI (tracking only).',
      danger: true,
      confirm: 'Revoke',
      input: { label: 'Reason', placeholder: 'e.g. key compromise, service retired', required: true },
    });
    if (reason === null) return;
    try {
      if (!(await withCA((local_only) => api.post(`/v1/certs/${enc(name)}/revoke`, { reason, local_only }), 'Revoke'))) return;
      toast('Certificate revoked');
      load();
    } catch (e) {
      toastError(e);
    }
  }

  async function del() {
    const ok = await ask({
      title: `Delete ${name}?`,
      message: (c?.source === 'issued' && !c.revoked_at ? 'It is revoked first, so it stops working against CECI. ' : atCA ? 'It is revoked at its CA first. ' : '') + 'Files already written by bindings stay on disk. Type the name to confirm.',
      danger: true,
      confirm: 'Delete',
      input: { label: 'Certificate name', match: name },
    });
    if (ok === null) return;
    try {
      if (!(await withCA((local) => api.del(`/v1/certs/${enc(name)}?confirm=${enc(name)}${local ? '&local_only=true' : ''}`), 'Delete'))) return;
      toast(`Deleted ${name}`);
      navigate('/certificates');
    } catch (e) {
      toastError(e);
    }
  }

  async function patch(body: Record<string, unknown>, msg: string) {
    try {
      await api.patch(`/v1/certs/${enc(name)}`, body);
      toast(msg);
    } catch (e) {
      toastError(e);
    }
    await load();
  }

  // ---- bindings ----
  function newBinding() {
    const base = pki?.allowed_dirs[0] ?? '/var/lib/ceci/out';
    bf = { id: 0, dir: `${base}/${name}`, owner: '', group: '', key_mode: '0600', reload: '' };
  }
  function editBinding(b: CertBinding) {
    bf = { id: b.id, dir: b.dir, owner: b.owner ?? '', group: b.group ?? '', key_mode: b.key_mode || '0600', reload: b.reload ?? '' };
  }
  async function saveBinding(e: Event) {
    e.preventDefault();
    if (!bf) return;
    const { id, ...body } = bf;
    try {
      const b = id
        ? await api.put<CertBinding>(`/v1/certs/${enc(name)}/bindings/${id}`, body)
        : await api.post<CertBinding>(`/v1/certs/${enc(name)}/bindings`, body);
      bf = null;
      if (b.last_error) toast(`Saved, but writing failed: ${b.last_error}`, 'err');
      else toast(`Written to ${b.dir}`);
      load();
    } catch (err) {
      toastError(err);
    }
  }
  async function applyBinding(b: CertBinding) {
    applying = b.id;
    try {
      const r = await api.post<CertBinding>(`/v1/certs/${enc(name)}/bindings/${b.id}/apply`);
      if (r.last_error) toast(r.last_error, 'err');
      else toast(`Files rewritten${r.reload ? ' and reload command run' : ''}`);
      load();
    } catch (e) {
      toastError(e);
    } finally {
      applying = 0;
    }
  }
  async function deleteBinding(b: CertBinding) {
    if ((await ask({ title: 'Remove binding?', message: `CECI stops updating ${b.dir}. The files there are left in place.`, confirm: 'Remove', danger: true })) === null) return;
    try {
      await api.del(`/v1/certs/${enc(name)}/bindings/${b.id}`);
      toast('Binding removed');
      load();
    } catch (e) {
      toastError(e);
    }
  }

  // ---- snippets ----
  const server = $derived(pki?.service_url ?? location.origin);
  const snippets = $derived.by(() => {
    if (!c) return [] as { id: string; label: string; code: string }[];
    const out: { id: string; label: string; code: string }[] = [];
    const client = c.profile === 'client' || c.profile === 'server+client';
    if (client && c.service) {
      out.push({ id: 'curl', label: 'curl (mTLS)', code: `curl --cert cert.pem --key key.pem --cacert ca.pem \\\n  "${server}${scoped('/v1/envs/prod/configs/app.env')}?format=dotenv"` });
      out.push({ id: 'run', label: 'ceci run', code: `# inject configs as env vars, authenticated by this certificate\nCECI_SERVER=${server} ceci run --dir ./tls \\\n  --env prod --config app.env -- node server.js` });
    }
    if (c.has_key) {
      out.push({ id: 'token', label: 'fetch with a token', code: `# the service "${c.service || '<service>'}" can fetch its own certificate + key\ncurl -H "Authorization: Bearer $CECI_TOKEN" \\\n  "${location.origin}/v1/certs/${name}/bundle?format=json"\n\n# or let ceci run write them to a private temp dir:\nCECI_SERVER=${location.origin} CECI_TOKEN=… ceci run --cert ${name} -- node server.js\n# → CECI_TLS_CERT, CECI_TLS_KEY, CECI_TLS_CA, CECI_TLS_FULLCHAIN` });
    }
    if (c.profile !== 'client') {
      out.push({ id: 'nginx', label: 'nginx', code: `ssl_certificate     ${bindingDir()}/fullchain.pem;\nssl_certificate_key ${bindingDir()}/key.pem;\n# require client certificates from CECI's CA (mTLS):\n# ssl_client_certificate ${bindingDir()}/ca.pem;\n# ssl_verify_client on;` });
      out.push({ id: 'node', label: 'Node.js', code: `const https = require('node:https');\nconst fs = require('node:fs');\nconst dir = '${bindingDir()}';\nhttps.createServer({\n  cert: fs.readFileSync(dir + '/fullchain.pem'),\n  key: fs.readFileSync(dir + '/key.pem'),\n  // ca: fs.readFileSync(dir + '/ca.pem'), requestCert: true, // mTLS\n}, app).listen(8443);` });
    }
    return out;
  });
  function bindingDir() {
    return c?.binding_list[0]?.dir ?? '/etc/ssl/' + name;
  }
  $effect(() => {
    if (snippets.length && !snippets.find((s) => s.id === snippet)) snippet = snippets[0].id;
  });
  const current = $derived(snippets.find((s) => s.id === snippet));
</script>

{#if c}
  <div class="page">
    <div class="page-head">
      <a class="btn ghost icon" href="/certificates" use:link aria-label="Back"><Icon name="back" /></a>
      <Icon name={c.profile === 'client' ? 'bot' : 'cert'} size={20} />
      <h1 class="mono">{c.name}</h1>
      <span class="badge {statusClass[c.status]}">{statusLabel[c.status]}</span>
      <span class="badge {c.source === 'issued' ? 'accent' : 'info'}">{c.source === 'ca' ? 'CA' : c.source === 'acme' ? 'ACME' : c.params.enrolled ? 'enrolled' : c.source}</span>
      <span class="badge">{profileLabel[c.profile] ?? c.profile}</span>
      {#if admin && !isCA}
        <div class="right row wrap">
          {#if c.has_key}<button class="btn" onclick={getBundle}><Icon name="download" /> Bundle</button>{/if}
          {#if featureOn('acme') && c.source === 'imported' && c.info.dns.length && !c.info.ips.length}<button class="btn" onclick={() => (converting = true)}><Icon name="refresh" /> Convert to ACME</button>{/if}
          {#if c.source === 'imported'}<button class="btn" onclick={() => (replacing = true)}><Icon name="upload" /> Replace</button>{/if}
          {#if renewable}<button class="btn primary" onclick={renew} disabled={renewing}><Icon name="refresh" /> {renewing ? 'Renewing…' : 'Renew'}</button>{/if}
        </div>
      {/if}
    </div>

    {#if c.revoked_at}
      <div class="card banner err"><Icon name="ban" /> Revoked {ago(c.revoked_at)} · {c.revoke_reason}{renewable ? ' · Renew to issue a new certificate under this name.' : ''}</div>
    {:else if c.chain_status && c.chain_status !== 'self-signed'}
      <div class="card banner warn"><Icon name="alert" /> Chain: {c.chain_status}. {c.source === 'imported' ? 'Upload the intermediate certificate(s) with Replace so clients can verify it.' : 'This is normal for a staging or private CA; browsers will not trust it unless they know that CA.'}</div>
    {/if}

    <div class="grid2">
      <div class="col" style="gap:16px">
        <div class="card validity">
          <div class="row wrap">
            <div class="col" style="gap:2px">
              <span class="faint small">{c.status === 'revoked' ? 'Was valid until' : c.not_after > Date.now() ? 'Expires' : 'Expired'}</span>
              <span class="big {statusClass[c.status]}">{c.not_after > Date.now() ? (leftDays >= 1 ? `${leftDays} day${leftDays === 1 ? '' : 's'}` : expiresIn(c.not_after).replace('in ', '')) : expiresIn(c.not_after)}</span>
              <span class="faint small">{stamp(c.not_after)}</span>
            </div>
            <div class="right col" style="gap:6px; align-items:flex-end">
              {#if !isCA && admin}
                {#if (c.source === 'issued' || c.source === 'acme') && !c.params.enrolled}
                  <label class="check small" title={c.has_key ? '' : 'Needs the private key on CECI'}>
                    Auto-renew <Switch size="sm" label="Auto-renew" checked={c.auto_renew} disabled={!c.has_key && !c.auto_renew} onchange={(on) => patch({ auto_renew: on }, on ? 'Auto-renew on' : 'Auto-renew off')} />
                  </label>
                {/if}
                {#if c.source === 'issued' && !c.params.enrolled}
                  <label class="check small">Keep private key <Switch size="sm" label="Keep private key" checked={c.keep_key} onchange={(on) => patch({ keep_key: on }, on ? 'The key will be kept' : 'The key is dropped when nothing needs it')} /></label>
                {/if}
              {/if}
            </div>
          </div>
          <div class="life"><span class={statusClass[c.status]} style="width:{used(c) * 100}%"></span></div>
          <div class="row faint small"><span>{date(c.not_before)}</span><span class="right">{date(c.not_after)}</span></div>
          {#if c.params.enrolled && c.source !== 'acme'}<p class="small faint" style="margin:0">The private key lives on the service host. It renews there with <code>ceci renew</code>.</p>{/if}
          {#if c.source === 'acme'}<p class="small faint" style="margin:0">Ordered from the ACME account <code>{c.params.acme_account}</code>{c.params.acme_profile ? ` (profile ${c.params.acme_profile})` : ''}{c.params.acme_solver ? `, answered by the solver ${c.params.acme_solver}` : ', answered over http-01'}. {c.params.enrolled ? 'Its key stays on the service host, where ceci agent renews it' : c.auto_renew ? 'It renews automatically inside the CA\'s renewal window (ARI) or at 2/3 of its lifetime' : 'Renew it yourself, or turn on auto-renew'}.</p>{/if}
          {#if c.auto_renew && c.source === 'issued'}<p class="small faint" style="margin:0"><Icon name="refresh" size={12} /> Renews automatically around {date(c.not_before + (c.not_after - c.not_before) * 2 / 3)}{c.bindings ? ' and rewrites its files' : ''}.</p>{/if}
        </div>

        {#if !isCA}
          <div class="card">
            <div class="row" style="margin-bottom:10px">
              <h3 style="margin:0"><Icon name="folder" size={15} /> Files on this server</h3>
              {#if admin && c.has_key}<button class="btn sm right" onclick={newBinding}><Icon name="plus" size={13} /> Add location</button>{/if}
            </div>
            {#each c.binding_list as b (b.id)}
              <div class="binding">
                <div class="row">
                  <code class="grow ellipsis">{b.dir}/</code>
                  {#if b.last_error}<span class="badge err" title={b.last_error}>error</span>
                  {:else if b.applied_serial === c.serial}<span class="badge ok"><Icon name="check" size={11} /> up to date</span>
                  {:else}<span class="badge warn">pending</span>{/if}
                  {#if admin}
                    <button class="btn ghost icon sm" title="Write files now" onclick={() => applyBinding(b)} disabled={applying === b.id}><span class:spin={applying === b.id} style="display:inline-flex"><Icon name="refresh" size={13} /></span></button>
                    <button class="btn ghost icon sm" title="Edit" onclick={() => editBinding(b)}><Icon name="edit" size={13} /></button>
                    <button class="btn ghost icon sm" title="Remove" onclick={() => deleteBinding(b)}><Icon name="trash" size={13} /></button>
                  {/if}
                </div>
                <div class="faint small">{c.binding_files.join(' · ')} · key {b.key_mode || '0600'}{b.owner || b.group ? ` · ${b.owner || '-'}:${b.group || '-'}` : ''}{b.applied_at ? ` · written ${ago(b.applied_at)}` : ''}</div>
                {#if b.reload}<div class="small"><Icon name="play" size={11} /> <code>{b.reload}</code></div>{/if}
                {#if b.last_error}<div class="small err-text">{b.last_error}</div>{/if}
                {#if b.last_output}<pre class="code-block out">{b.last_output}</pre>{/if}
              </div>
            {:else}
              <p class="faint small" style="margin:0">
                {#if c.has_key}Write cert.pem, key.pem, fullchain.pem, chain.pem and ca.pem to a directory for a service on this machine. CECI rewrites them on renewal and can run a reload command such as <code>pm2 reload api</code> or <code>systemctl reload nginx</code>.
                {:else}The private key is not stored on CECI, so it cannot be written to files.{c.source === 'issued' && !c.params.enrolled ? ' Turn on “Keep private key” and renew to enable this.' : ''}{/if}
              </p>
            {/each}
          </div>

          {#if snippets.length}
            <div class="card">
              <div class="row" style="margin-bottom:10px">
                <h3 style="margin:0"><Icon name="terminal" size={15} /> Use it</h3>
                <div class="seg right">
                  {#each snippets as s}<button class:on={snippet === s.id} onclick={() => (snippet = s.id)}>{s.label}</button>{/each}
                </div>
              </div>
              {#if current}
                <div class="row" style="align-items:flex-start">
                  <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
                  <pre class="code-block grow snip" tabindex="0">{current.code}</pre>
                  <button class="btn icon" title="Copy" onclick={async () => toast((await copy(current!.code)) ? 'Copied' : 'Copy failed', 'info')}><Icon name="copy" /></button>
                </div>
              {/if}
            </div>
          {/if}
        {/if}
      </div>

      <div class="col" style="gap:16px">
        <div class="card">
          <dl class="kv">
            {#if c.service}<dt>Service</dt><dd><b>{c.service}</b> <span class="faint">· mTLS identity</span></dd>{/if}
            <dt>Subject</dt><dd>{c.info.subject || '—'}</dd>
            {#if c.info.dns.length}<dt>DNS</dt><dd class="mono small">{c.info.dns.join(', ')}</dd>{/if}
            {#if c.info.ips.length}<dt>IPs</dt><dd class="mono small">{c.info.ips.join(', ')}</dd>{/if}
            {#if c.info.uris.length}<dt>URIs</dt><dd class="mono small">{c.info.uris.join(', ')}</dd>{/if}
            <dt>Issuer</dt><dd>{c.info.issuer}</dd>
            <dt>Usage</dt><dd>{c.info.usages.join(', ') || '—'}</dd>
            {#if c.params?.profile && c.params.profile !== c.profile}<dt>Profile</dt><dd><code>{c.params.profile}</code>{#if c.info.short_lived} <span class="faint">· short-lived, renewed at half its life</span>{/if}</dd>{/if}
            {#if c.info.capabilities}
              {@const cap = c.info.capabilities}
              <dt>Capabilities</dt>
              <dd class="small">
                <span class="faint">Snapshot when issued; verifiers read it offline.</span>
                {#if cap.project}<div>Project <b>{cap.project}</b>{#if cap.environment} · environment <b>{cap.environment}</b>{/if}</div>{/if}
                {#if cap.roles?.length}<div>Roles <span class="mono">{cap.roles.join(', ')}</span></div>{/if}
                {#if cap.scopes?.length}<div>Scopes <span class="mono">{cap.scopes.join(', ')}</span></div>{/if}
                {#if cap.entitlements?.length}<div>Entitlements <span class="mono">{cap.entitlements.join(', ')}</span></div>{/if}
                {#if cap.license}<div>License <span class="mono">{cap.license.id}</span> · {cap.license.state}</div>{/if}
              </dd>
            {/if}
            <dt>Key</dt><dd>{c.info.key_type} · {c.has_key ? 'stored on CECI (encrypted)' : 'not stored'}</dd>
            <dt>Serial</dt><dd class="mono small">{c.serial}</dd>
            <dt>SHA-256</dt><dd class="mono small">{colonHex(c.fingerprint)}</dd>
            <dt>Created</dt><dd>{stamp(c.created_at)} · {c.created_by || '—'}</dd>
            {#if c.updated_at !== c.created_at}<dt>Updated</dt><dd>{stamp(c.updated_at)}</dd>{/if}
            <dt>Notes</dt>
            <dd>
              {#if editingNotes}
                <form class="row" onsubmit={(e) => { e.preventDefault(); editingNotes = false; patch({ notes }, 'Notes saved'); }}>
                  <input class="input grow" bind:value={notes} />
                  <button class="btn sm primary">Save</button>
                </form>
              {:else}
                <span class:faint={!c.notes}>{c.notes || 'none'}</span>
                {#if admin && !isCA}<button class="btn ghost icon sm" title="Edit notes" onclick={() => (editingNotes = true)}><Icon name="edit" size={12} /></button>{/if}
              {/if}
            </dd>
          </dl>
          <hr />
          <div class="row wrap">
            <button class="btn sm" onclick={() => (showPem = !showPem)}><Icon name="file" size={13} /> {showPem ? 'Hide' : 'Show'} PEM</button>
            <a class="btn sm" href="/v1/certs/{enc(name)}/pem" download><Icon name="download" size={13} /> Certificate + chain</a>
            {#if admin && !isCA}
              <span class="right row">
                {#if !c.revoked_at && c.name !== 'ceci-server'}<button class="btn sm danger-ghost" onclick={revoke}><Icon name="ban" size={13} /> Revoke</button>{/if}
                {#if c.name !== 'ceci-server'}<button class="btn sm danger-ghost" onclick={del}><Icon name="trash" size={13} /> Delete</button>{/if}
              </span>
            {/if}
          </div>
          {#if showPem}
            <div class="row" style="align-items:flex-start;margin-top:10px">
              <pre class="code-block grow pem">{c.cert_pem}{c.chain_pem}</pre>
              <div class="col">
                <button class="btn icon" title="Copy" onclick={async () => toast((await copy((c?.cert_pem ?? '') + (c?.chain_pem ?? ''))) ? 'PEM copied' : 'Copy failed', 'info')}><Icon name="copy" /></button>
                <button class="btn icon" title="Save cert.pem" onclick={() => download(`${name}.pem`, c?.cert_pem ?? '', 'application/x-pem-file')}><Icon name="download" /></button>
              </div>
            </div>
          {/if}
        </div>

        {#if acme?.orders.length}
          <div class="card flush">
            <div class="row" style="padding:12px 14px 4px"><h3 style="margin:0">Orders at the CA</h3></div>
            {#if acme.renewal?.failures}
              <p class="small err-text sched">The last {acme.renewal.failures === 1 ? 'renewal' : `${acme.renewal.failures} renewals`} failed{acme.renewal.next_try_at ? `; next try ${stamp(acme.renewal.next_try_at)}` : ''}.</p>
            {:else if acme.renewal?.renew_at && c.auto_renew}
              <p class="small faint sched">Next renewal {stamp(acme.renewal.renew_at)}{acme.renewal.ari_start && acme.renewal.ari_end ? `, inside the CA's window of ${date(acme.renewal.ari_start)} to ${date(acme.renewal.ari_end)}` : ''}.</p>
            {/if}
            <table class="t">
              <tbody>
                {#each acme.orders as o (o.id)}
                  <tr>
                    <td class="nowrap faint small" title={stamp(o.created_at)}>{ago(o.created_at)}</td>
                    <td class="small">{orderKind[o.kind]}{#if o.problem}<div class="err-text problem">{o.problem}</div>{/if}</td>
                    <td style="text-align:right"><span class="badge {orderStatus[o.status].cls}">{orderStatus[o.status].label}</span></td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}

        {#if events.length}
          <div class="card flush">
            <div class="row" style="padding:12px 14px 4px"><h3 style="margin:0">History</h3><a class="right small" href="/audit?resource={enc(res)}" use:link>All →</a></div>
            <table class="t">
              <tbody>
                {#each events as e (e.id)}
                  <tr>
                    <td class="nowrap faint small" title={stamp(e.ts)}>{ago(e.ts)}</td>
                    <td><code>{e.action}</code></td>
                    <td class="small ellipsis" style="max-width:140px">{e.actor_name || '—'}</td>
                    <td><span class="badge {e.outcome === 'allow' ? 'ok' : e.outcome === 'deny' ? 'err' : 'warn'}">{e.outcome}</span></td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </div>
    </div>
  </div>
{/if}

{#if fresh}
  <Modal title={fresh.title} onclose={() => (fresh = null)} width={560}>
    <DownloadPanel link={fresh.link} name={name} keepKey={c?.keep_key ?? false} />
    {#snippet footer()}<button class="btn primary" onclick={() => (fresh = null)}>Done</button>{/snippet}
  </Modal>
{/if}

{#if replacing}
  <CertImport replace={name} onclose={() => (replacing = false)} ondone={() => { replacing = false; toast('Certificate replaced'); load(); }} />
{/if}

{#if converting && c}
  <CertOrder convert={c} onclose={() => { converting = false; load(); }} ondone={() => { converting = false; toast('Converted. CECI renews it from now on.'); load(); }} />
{/if}

{#if bf}
  <Modal title={bf.id ? 'Edit file location' : 'Write files for a local service'} onclose={() => (bf = null)} width={580}>
    <form id="binding" class="form-grid" onsubmit={saveBinding}>
      <label class="field full">Directory
        <input class="input mono" bind:value={bf.dir} required />
        <span class="hint">Allowed: {pki?.allowed_dirs.join(', ')}. Change <code>inject.allowed_dirs</code> in ceci.yaml to allow more.</span>
      </label>
      <label class="field">Owner <span class="hint">optional; CECI must run as root</span><input class="input mono" bind:value={bf.owner} placeholder="www-data" /></label>
      <label class="field">Group <input class="input mono" bind:value={bf.group} placeholder="ssl-cert" /></label>
      <label class="field">key.pem permissions
        <select class="input" bind:value={bf.key_mode}>
          <option value="0600">0600 (owner only)</option>
          <option value="0640">0640 (owner + group read)</option>
          <option value="0660">0660</option>
        </select>
      </label>
      <label class="field full">Reload command <span class="hint">{owner ? 'runs after the files change (60 s timeout)' : 'only owners can set this'}</span>
        <input class="input mono" bind:value={bf.reload} placeholder="pm2 reload api   ·   systemctl reload nginx   ·   kill -HUP $(cat /run/app.pid)" disabled={!owner || !pki?.allow_hooks} />
        {#if pki && !pki.allow_hooks}<span class="hint">Disabled by <code>inject.allow_hooks: false</code>.</span>{/if}
      </label>
    </form>
    {#snippet footer()}
      <button class="btn" onclick={() => (bf = null)}>Cancel</button>
      <button class="btn primary" form="binding">{bf?.id ? 'Save & write' : 'Write files'}</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .grid2 { display: grid; grid-template-columns: minmax(0, 1.15fr) minmax(0, 1fr); gap: 16px; align-items: start; }
  .banner { display: flex; gap: 10px; align-items: center; margin-bottom: 16px; font-size: 13.5px; }
  .banner.err { color: var(--err); border-color: color-mix(in srgb, var(--err) 40%, var(--line)); }
  .banner.warn { color: var(--warn); border-color: color-mix(in srgb, var(--warn) 40%, var(--line)); }
  .validity { display: flex; flex-direction: column; gap: 10px; }
  .big { font-size: 28px; font-weight: 650; letter-spacing: -0.02em; }
  .big.ok { color: var(--ok); } .big.warn { color: var(--warn); } .big.err { color: var(--err); }
  .life { height: 6px; border-radius: 3px; background: var(--bg-3); overflow: hidden; }
  .life span { display: block; height: 100%; background: var(--ok); }
  .life span.warn { background: var(--warn); }
  .life span.err { background: var(--err); }
  .life span:not(.ok):not(.warn):not(.err) { background: var(--text-3); }
  h3 { display: flex; align-items: center; gap: 8px; }
  .binding { display: flex; flex-direction: column; gap: 4px; padding: 10px 0; border-top: 1px solid var(--line); }
  .binding:first-of-type { border-top: 0; padding-top: 0; }
  .out { margin: 4px 0 0; font-size: 11.5px; max-height: 120px; overflow: auto; }
  .err-text { color: var(--err); }
  .sched { margin: 0; padding: 2px 14px 8px; }
  .problem { overflow-wrap: anywhere; }
  .snip, .pem { margin: 0; font-size: 12px; white-space: pre; overflow: auto; max-height: 320px; }
  .danger-ghost { color: var(--err); }
  @media (max-width: 1100px) { .grid2 { grid-template-columns: minmax(0, 1fr); } }
</style>
