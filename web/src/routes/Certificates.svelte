<script lang="ts">
  import { onMount } from 'svelte';
  import { api, enc, nextCursor, type Cert, type PKIInfo, type PrincipalInfo, type EnrollToken, type AcmeOrder } from '../lib/api';
  import { link, navigate, query, route, setQuery } from '../lib/router.svelte';
  import { can, featureOn, toast, toastError } from '../lib/state.svelte';
  import { copy } from '../lib/util';
  import { colonHex, date, expiresIn, names, profileLabel, statusClass, statusLabel, used } from '../lib/certs';
  import Icon from '../lib/components/Icon.svelte';
  import CertIssue from './CertIssue.svelte';
  import CertImport from './CertImport.svelte';
  import CertEnroll from './CertEnroll.svelte';
  import CertOrder from './CertOrder.svelte';
  import { orderStatus } from '../lib/acme';
  import CertProfiles from '../lib/components/CertProfiles.svelte';

  let list = $state<Cert[]>([]);
  let pki = $state<PKIInfo | null>(null);
  let services = $state<string[]>([]);
  let tokens = $state<EnrollToken[]>([]);
  let orders = $state<AcmeOrder[]>([]);
  let loaded = $state(false);
  let filter = $state(query().get('filter') ?? 'all');
  let search = $state('');
  let showCA = $state(false);
  let modal = $state<'' | 'issue' | 'import' | 'enroll' | 'order'>('');
  let preset = $state<{ service?: string; profile?: string }>({});
  const admin = $derived(can('admin'));

  // Certificates arrive in pages (RFC-005 section 9.4): fleets have thousands.
  const pageSize = 500;
  let next = $state('');
  let loadingMore = $state(false);
  async function loadMore() {
    loadingMore = true;
    try {
      const l = await api.get<Cert[]>(`/v1/certs?limit=${pageSize}&cursor=${encodeURIComponent(next)}`);
      list = [...list, ...l];
      next = nextCursor(l);
    } catch (e) {
      toastError(e);
    } finally {
      loadingMore = false;
    }
  }

  async function load() {
    try {
      const [l, p] = await Promise.all([api.get<Cert[]>(`/v1/certs?limit=${pageSize}`), api.get<PKIInfo>('/v1/pki')]);
      list = l;
      next = nextCursor(l);
      pki = p;
      api.get<{ orders: AcmeOrder[] }>('/v1/acme/orders').then((r) => (orders = r.orders), () => {});
      if (admin) {
        const [pr, tk] = await Promise.all([api.get<PrincipalInfo[]>('/v1/principals').catch(() => []), api.get<EnrollToken[]>('/v1/enroll-tokens').catch(() => [])]);
        services = pr.filter((x) => x.kind === 'service' && !x.disabled).map((x) => x.name);
        tokens = tk;
      }
    } catch (e) {
      toastError(e);
    } finally {
      loaded = true;
    }
  }

  onMount(load);

  // ?issue[=service], ?enroll[=service], ?import, ?order open the matching dialog (links from Settings and ⌘K).
  $effect(() => {
    const q = new URLSearchParams(route.search);
    if (q.get('issue') !== null) open('issue', { service: q.get('issue') || undefined, profile: q.get('issue') ? 'client' : undefined });
    else if (q.get('enroll') !== null) open('enroll', { service: q.get('enroll') || undefined });
    else if (q.get('import') !== null) open('import');
    else if (q.get('order') !== null && featureOn('acme')) open('order');
  });

  function open(m: typeof modal, p: typeof preset = {}) {
    preset = p;
    modal = m;
  }
  function closeModal() {
    modal = '';
    setQuery({ issue: null, enroll: null, import: null, order: null });
  }

  const leafs = $derived(list.filter((c) => c.source !== 'ca'));
  const counts = $derived({
    all: leafs.length,
    attention: leafs.filter((c) => c.status === 'warning' || c.status === 'critical' || c.status === 'expired').length,
    issued: leafs.filter((c) => c.source === 'issued').length,
    acme: leafs.filter((c) => c.source === 'acme').length,
    imported: leafs.filter((c) => c.source === 'imported').length,
    revoked: leafs.filter((c) => c.status === 'revoked').length,
  });
  const filters = [
    { id: 'all', label: 'All' },
    { id: 'attention', label: 'Needs attention' },
    { id: 'issued', label: 'Issued by CECI' },
    { id: 'acme', label: 'Public (ACME)' },
    { id: 'imported', label: 'Imported' },
    { id: 'revoked', label: 'Revoked' },
  ] as const;

  const shown = $derived(
    leafs.filter((c) => {
      if (filter === 'attention' && !['warning', 'critical', 'expired'].includes(c.status)) return false;
      if (filter === 'issued' && c.source !== 'issued') return false;
      if (filter === 'acme' && c.source !== 'acme') return false;
      if (filter === 'imported' && c.source !== 'imported') return false;
      if (filter === 'revoked' && c.status !== 'revoked') return false;
      if (filter !== 'revoked' && filter !== 'all' && c.status === 'revoked') return false;
      const s = search.trim().toLowerCase();
      if (!s) return true;
      return [c.name, c.service, c.info.subject, ...names(c)].some((x) => x.toLowerCase().includes(s));
    }),
  );
  const pendingTokens = $derived(tokens.filter((t) => !t.used_at && t.expires_at > Date.now()));

  function setFilter(f: string) {
    filter = f;
    setQuery({ filter: f === 'all' ? null : f });
  }

  async function onIssued(c: Cert) {
    closeModal();
    await load();
    navigate(`/certificates/${enc(c.name)}?fresh=1`);
  }

  async function onOrdered(c: Cert | null) {
    if (c) return onIssued(c);
    closeModal();
    load();
  }

  async function cancelOrder(o: AcmeOrder) {
    try {
      await api.del(`/v1/acme/orders/${o.id}`);
      orders = orders.filter((x) => x.id !== o.id);
      toast('Order cancelled');
    } catch (e) {
      toastError(e);
    }
  }

  async function revokeToken(t: EnrollToken) {
    try {
      await api.del(`/v1/enroll-tokens/${enc(t.id)}`);
      tokens = tokens.filter((x) => x.id !== t.id);
      toast('Enrollment token deleted');
    } catch (e) {
      toastError(e);
    }
  }
</script>

<div class="page wide">
  <div class="page-head">
    <h1>Certificates</h1>
    <span class="sub">Issue, import and track certificates; give services an identity for mTLS.</span>
    {#if admin}
      <div class="right row wrap">
        <button class="btn" onclick={() => open('import')}><Icon name="upload" /> Import</button>
        {#if featureOn('acme')}<button class="btn" onclick={() => open('order')}><Icon name="link" /> Order public</button>{/if}
        <button class="btn" onclick={() => open('enroll')}><Icon name="terminal" /> Enroll a service</button>
        <button class="btn primary" onclick={() => open('issue')}><Icon name="plus" /> Issue certificate</button>
      </div>
    {/if}
  </div>

  {#if pki}
    <div class="card ca">
      <div class="row">
        <span class="ca-icon"><Icon name="shield" size={18} /></span>
        <div class="grow col" style="gap:2px">
          <b>Internal certificate authority</b>
          <span class="faint small">{pki.ca.root.common_name} · root valid until {date(pki.ca.root.not_after)} · intermediate until {date(pki.ca.intermediate.not_after)}</span>
        </div>
        <a class="btn sm" href="/pki/ca.pem" download="ceci-ca.pem"><Icon name="download" size={13} /> ca.pem</a>
        <button class="btn ghost sm" onclick={() => (showCA = !showCA)}>{showCA ? 'Less' : 'Details'}</button>
      </div>
      <div class="row wrap ca-facts">
        <span class="fact"><span class="faint">Fingerprint</span>
          <button class="mono linkish" title="Copy" onclick={async () => toast((await copy(pki!.ca.fingerprint)) ? 'Fingerprint copied' : 'Copy failed', 'info')}>{pki.ca.fingerprint.slice(0, 30)}… <Icon name="copy" size={12} /></button></span>
        <span class="fact"><span class="faint">Services connect to</span> <code>{pki.service_url}</code>
          {#if pki.mtls_listen}<span class="badge ok"><Icon name="lock" size={11} /> mTLS {pki.client_auth}</span>{:else}<span class="badge warn">mTLS listener off</span>{/if}</span>
      </div>
      {#if showCA}
        <div class="ca-more">
          <dl class="kv">
            <dt>Root</dt><dd>{pki.ca.root.subject}<br /><span class="mono faint small">{colonHex(pki.ca.root.fingerprint)}</span></dd>
            <dt>Intermediate</dt><dd>{pki.ca.intermediate.subject}<br /><span class="mono faint small">{colonHex(pki.ca.intermediate.fingerprint)}</span></dd>
            {#if pki.server_cert}<dt>CECI's own TLS</dt><dd>{pki.server_cert.names.join(', ')} · renews automatically, valid until {date(pki.server_cert.not_after)}</dd>{/if}
            <dt>Public files</dt><dd><a href="/pki/ca.pem">/pki/ca.pem</a> · <a href="/pki/chain.pem">/pki/chain.pem</a> · <a href="/pki/crl.pem">/pki/crl.pem</a> (revocation list)</dd>
          </dl>
          <p class="faint small" style="margin:8px 0 0">Both CA keys are stored on this server, encrypted with the master key, so issuing is one click. Rotate the intermediate with <code>ceci ca rotate-intermediate</code>; existing certificates keep working.</p>
          <CertProfiles />
        </div>
      {/if}
    </div>
  {/if}

  {#if pendingTokens.length}
    <div class="card tokens">
      <div class="row small"><Icon name="terminal" size={14} /> <b>Waiting for enrollment</b><span class="faint">single-use tokens not redeemed yet</span></div>
      {#each pendingTokens as t (t.id)}
        <div class="row small tok">
          <code>{t.cert_name}</code><span class="faint">for {t.service} · {t.params.profile} · token expires {expiresIn(t.expires_at)}</span>
          {#if t.allow_cidr}<span class="badge">from {t.allow_cidr}</span>{/if}
          <button class="btn ghost sm right" onclick={() => revokeToken(t)}><Icon name="x" size={13} /> Cancel</button>
        </div>
      {/each}
    </div>
  {/if}

  {#if orders.length}
    <div class="card tokens">
      <div class="row small"><Icon name="link" size={14} /> <b>Orders at public CAs</b><span class="faint">no certificate yet</span></div>
      {#each orders as o (o.id)}
        <div class="row small tok">
          <code class="nowrap">{o.cert_name}</code><span class="badge {orderStatus[o.status].cls}">{orderStatus[o.status].label}</span>
          <span class="faint order-text">{o.problem || o.names.join(', ')}</span>
          {#if admin && o.status === 'awaiting_csr'}<button class="btn ghost sm right" onclick={() => cancelOrder(o)}><Icon name="x" size={13} /> Cancel</button>{/if}
        </div>
      {/each}
    </div>
  {/if}

  <div class="row wrap" style="margin:16px 0 12px">
    {#each filters as f}
      <button class="chip" class:on={filter === f.id} onclick={() => setFilter(f.id)}>
        {f.label} <span class="faint">{counts[f.id]}</span>
      </button>
    {/each}
    <div class="row searchbox right">
      <Icon name="search" size={14} />
      <input placeholder="Name, service, DNS…" aria-label="Search certificates" bind:value={search} />
    </div>
  </div>

  <div class="card flush" style="overflow:auto">
    <table class="t">
      <thead><tr><th>Certificate</th><th>Type</th><th>Names</th><th style="width:240px">Expires</th><th></th></tr></thead>
      <tbody>
        {#each shown as c (c.id)}
          <tr class="click" onclick={() => navigate(`/certificates/${enc(c.name)}`)}>
            <td>
              <div class="row" style="gap:8px">
                <Icon name={c.profile === 'client' ? 'bot' : 'cert'} size={15} />
                <a class="mono" href="/certificates/{enc(c.name)}" use:link onclick={(e) => e.stopPropagation()}><b>{c.name}</b></a>
                {#if c.name === 'ceci-server' || c.name === 'ceci-acme'}<span class="badge accent">CECI</span>{/if}
              </div>
              {#if c.service}<div class="faint small" style="margin:2px 0 0 23px">service <b>{c.service}</b></div>{/if}
            </td>
            <td class="nowrap">
              <span class="badge {c.source === 'issued' ? 'accent' : 'info'}">{c.source === 'issued' ? (c.params.enrolled ? 'enrolled' : 'issued') : c.source === 'acme' ? 'ACME' : 'imported'}</span>
              <span class="badge">{profileLabel[c.profile] ?? c.profile}</span>
            </td>
            <td class="small ellipsis" style="max-width:280px">{names(c).join(', ') || c.info.uris.join(', ') || c.info.common_name}</td>
            <td>
              <div class="row" style="gap:8px">
                <span class="badge {statusClass[c.status]}">{c.status === 'revoked' ? 'revoked' : expiresIn(c.not_after)}</span>
                <span class="faint small nowrap">{date(c.not_after)}</span>
              </div>
              <div class="life"><span class={statusClass[c.status]} style="width:{used(c) * 100}%"></span></div>
            </td>
            <td class="nowrap faint" style="text-align:right">
              {#if c.auto_renew}<span title="Renews automatically"><Icon name="refresh" size={13} /></span>{/if}
              {#if c.bindings}<span title="{c.bindings} file binding(s)"><Icon name="folder" size={13} /></span>{/if}
              {#if c.has_key}<span title="Private key stored on CECI (encrypted)"><Icon name="key" size={13} /></span>{/if}
              {#if c.chain_status && c.chain_status !== 'self-signed'}<span title={c.chain_status} style="color:var(--warn)"><Icon name="alert" size={13} /></span>{/if}
            </td>
          </tr>
        {:else}
          <tr><td colspan="5">
            {#if !loaded}
              <div class="empty faint">Loading…</div>
            {:else if leafs.length === 0}
              <div class="empty">
                <div class="big">No certificates yet</div>
                <div class="steps">
                  <div><b>Issue</b> a certificate from CECI's own CA. Server certificates are for your services; client certificates let a service call CECI over mTLS.</div>
                  <div><b>Enroll</b> a service when its private key should never leave its host: it runs <code>ceci enroll</code> with a one-time token.</div>
                  <div><b>Order public</b> certificates that browsers trust, for example from Let's Encrypt. CECI renews them.</div>
                  <div><b>Import</b> certificates you already have to track their expiry and write them to disk for local services.</div>
                </div>
                {#if admin}<button class="btn primary" onclick={() => open('issue')}><Icon name="plus" /> Issue your first certificate</button>{/if}
              </div>
            {:else}
              <div class="empty faint">No certificates match.</div>
            {/if}
          </td></tr>
        {/each}
      </tbody>
    </table>
  </div>
  {#if next}
    <div class="row" style="margin-top:10px">
      <span class="faint small">Showing the first {list.length} certificates; the counts above cover these only.</span>
      <button class="btn sm right" onclick={loadMore} disabled={loadingMore}>Load more</button>
    </div>
  {/if}
</div>

{#if modal === 'issue'}
  <CertIssue {services} {preset} defaultTTL={pki?.default_ttl ?? ''} onclose={closeModal} ondone={onIssued} />
{:else if modal === 'import'}
  <CertImport {services} onclose={closeModal} ondone={onIssued} />
{:else if modal === 'order'}
  <CertOrder {services} onclose={() => { closeModal(); load(); }} ondone={onOrdered} />
{:else if modal === 'enroll' && pki}
  <CertEnroll {services} {preset} onclose={closeModal} ondone={() => load()} />
{/if}

<style>
  .wide { max-width: 1400px; }
  .ca { display: flex; flex-direction: column; gap: 10px; }
  .ca-icon { width: 34px; height: 34px; border-radius: 9px; display: grid; place-items: center; color: var(--ok); background: color-mix(in srgb, var(--ok) 13%, transparent); }
  .ca-facts { gap: 8px 18px; font-size: 13px; padding-left: 44px; }
  .fact { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 2px 8px; }
  @media (max-width: 820px) { .ca-facts { padding-left: 0; } .ca > .row:first-child { flex-wrap: wrap; } .ca > .row:first-child > .grow { flex-basis: 60%; } }
  .linkish { background: none; border: 0; color: var(--text-2); cursor: pointer; display: inline-flex; gap: 4px; align-items: center; font-size: 12px; padding: 0; }
  .linkish:hover { color: var(--text); }
  .ca-more { padding: 10px 0 0 44px; border-top: 1px solid var(--line); }
  .tokens { margin-top: 12px; display: flex; flex-direction: column; gap: 6px; }
  .tok { padding: 6px 0 0 22px; }
  .order-text { min-width: 0; overflow-wrap: anywhere; }
  .searchbox { height: 32px; padding: 0 10px; border: 1px solid var(--line); border-radius: var(--radius); background: var(--bg); color: var(--text-3); }
  .searchbox input { border: 0; outline: 0; background: transparent; color: var(--text); font: inherit; width: 200px; }
  .life { height: 3px; border-radius: 2px; background: var(--bg-3); margin-top: 6px; overflow: hidden; max-width: 220px; }
  .life span { display: block; height: 100%; background: var(--ok); }
  .life span.warn { background: var(--warn); }
  .life span.err { background: var(--err); }
  .life span:not(.ok):not(.warn):not(.err) { background: var(--text-3); }
  .steps { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; text-align: left; max-width: 860px; margin: 14px auto 18px; font-size: 13px; color: var(--text-2); }
  .steps > div { padding: 12px; border: 1px solid var(--line); border-radius: var(--radius); }
  :global(dl.kv) { display: grid; grid-template-columns: max-content 1fr; gap: 6px 18px; margin: 0; font-size: 13px; }
  :global(dl.kv dt) { color: var(--text-3); }
  :global(dl.kv dd) { margin: 0; min-width: 0; overflow-wrap: anywhere; }
  @media (max-width: 900px) { .steps { grid-template-columns: 1fr; } }
</style>
