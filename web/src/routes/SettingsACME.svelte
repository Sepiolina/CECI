<script lang="ts">
  import { onMount } from 'svelte';
  import { api, enc, type AcmeAccount, type AcmeDirectory, type AcmeOrder, type AcmeSolver } from '../lib/api';
  import { followOrder, solverKinds, type OrderResult } from '../lib/acme';
  import { ask, featureOn, toast, toastError } from '../lib/state.svelte';
  import Icon from '../lib/components/Icon.svelte';
  import Modal from '../lib/components/Modal.svelte';
  import FeatureOff from '../lib/components/FeatureOff.svelte';

  let accounts = $state<AcmeAccount[]>([]);
  let solvers = $state<AcmeSolver[]>([]);
  let loaded = $state(false);

  async function load() {
    try {
      const [a, s] = await Promise.all([
        api.get<{ accounts: AcmeAccount[] }>('/v1/acme/accounts'),
        api.get<{ solvers: AcmeSolver[] }>('/v1/acme/solvers'),
      ]);
      accounts = a.accounts;
      solvers = s.solvers;
      loaded = true;
    } catch (e) {
      toastError(e);
    }
  }
  onMount(load);

  const presets = [
    { id: 'letsencrypt', label: "Let's Encrypt" },
    { id: 'letsencrypt-staging', label: "Let's Encrypt staging (for trying things out)" },
    { id: '', label: 'Another CA…' },
  ];
  const presetURL: Record<string, string> = {
    'https://acme-v02.api.letsencrypt.org/directory': "Let's Encrypt",
    'https://acme-staging-v02.api.letsencrypt.org/directory': "Let's Encrypt staging",
  };

  // ---- account ----
  const emptyAccount = { preset: 'letsencrypt', url: '', name: 'letsencrypt', contact: '', eab_kid: '', eab_hmac: '' };
  let af = $state<typeof emptyAccount | null>(null);
  let dir = $state<AcmeDirectory | null>(null);
  let agreed = $state(false);
  let busy = $state(false);

  function pickPreset() {
    dir = null;
    agreed = false;
    if (af) af.name = af.preset || '';
  }
  async function askCA() {
    if (!af) return;
    busy = true;
    try {
      dir = await api.get<AcmeDirectory>(`/v1/acme/directory?url=${enc(af.preset || af.url.trim())}`);
    } catch (e) {
      toastError(e);
    } finally {
      busy = false;
    }
  }
  async function saveAccount(e: Event) {
    e.preventDefault();
    if (!af) return;
    if (!dir) return askCA();
    busy = true;
    try {
      await api.post('/v1/acme/accounts', {
        name: af.name.trim(), directory: af.preset || af.url.trim(), contact: af.contact.trim(), agree_terms: dir.terms,
        eab_kid: af.eab_kid.trim(), eab_hmac: af.eab_hmac.trim(),
      });
      toast(`Account ${af.name} registered`);
      af = null;
      load();
    } catch (err) {
      toastError(err);
    } finally {
      busy = false;
    }
  }
  async function deleteAccount(a: AcmeAccount) {
    if ((await ask({ title: `Delete account ${a.name}?`, message: 'It is also deactivated at the CA, which cannot be undone.', confirm: 'Delete', danger: true })) === null) return;
    try {
      await api.del(`/v1/acme/accounts/${enc(a.name)}`);
      toast('Account deleted');
      load();
    } catch (e) {
      toastError(e);
    }
  }

  // ---- solver ----
  const emptySolver = {
    old: '', name: '', kind: 'dns-01-rfc2136' as AcmeSolver['kind'], domains: '', nameservers: '', propagation_timeout: '',
    command: '', args: '', env: '', server: '', zone: '', tsig_name: '', tsig_algorithm: 'hmac-sha256', tsig_secret: '', ttl: 60,
  };
  let sf = $state<typeof emptySolver | null>(null);
  let sfEnvKeys = $state<string[]>([]);

  function editSolver(s: AcmeSolver) {
    sfEnvKeys = s.env_keys ?? [];
    sf = {
      old: s.name, name: s.name, kind: s.kind, domains: s.domains.join(', '), nameservers: (s.nameservers ?? []).join(', '),
      propagation_timeout: s.propagation_timeout ?? '', command: s.command ?? '', args: (s.args ?? []).join('\n'), env: '',
      server: s.server ?? '', zone: s.zone ?? '', tsig_name: s.tsig_name ?? '', tsig_algorithm: s.tsig_algorithm || 'hmac-sha256', tsig_secret: '', ttl: s.ttl || 60,
    };
  }
  const words = (s: string) => s.split(/[\s,]+/).filter(Boolean);
  async function saveSolver(e: Event) {
    e.preventDefault();
    if (!sf) return;
    const body: Record<string, unknown> = { name: sf.name.trim(), kind: sf.kind, domains: words(sf.domains) };
    if (sf.kind !== 'http-01') Object.assign(body, { nameservers: words(sf.nameservers), propagation_timeout: sf.propagation_timeout.trim() });
    if (sf.kind === 'dns-01-hook') {
      const env: Record<string, string> = {};
      for (const line of sf.env.split('\n').filter((l) => l.trim())) {
        const i = line.indexOf('=');
        if (i < 1) return toast(`"${line}" is not KEY=value`, 'err');
        env[line.slice(0, i).trim()] = line.slice(i + 1);
      }
      Object.assign(body, { command: sf.command.trim(), args: sf.args.split('\n').filter(Boolean) });
      if (Object.keys(env).length) body.env = env;
    }
    if (sf.kind === 'dns-01-rfc2136')
      Object.assign(body, { server: sf.server.trim(), zone: sf.zone.trim(), tsig_name: sf.tsig_name.trim(), tsig_algorithm: sf.tsig_algorithm, tsig_secret: sf.tsig_secret.trim(), ttl: Number(sf.ttl) || 0 });
    busy = true;
    try {
      if (sf.old) await api.put(`/v1/acme/solvers/${enc(sf.old)}`, body);
      else await api.post('/v1/acme/solvers', body);
      toast('Solver saved');
      sf = null;
      load();
    } catch (err) {
      toastError(err);
    } finally {
      busy = false;
    }
  }
  async function deleteSolver(s: AcmeSolver) {
    if ((await ask({ title: `Delete solver ${s.name}?`, confirm: 'Delete', danger: true })) === null) return;
    try {
      await api.del(`/v1/acme/solvers/${enc(s.name)}`);
      toast('Solver deleted');
      load();
    } catch (e) {
      toastError(e);
    }
  }

  // ---- dry run ----
  let tf = $state<{ solver: string; account: string; name: string } | null>(null);
  let result = $state<AcmeOrder | null>(null);
  function openTest(s: AcmeSolver) {
    result = null;
    const staging = accounts.find((a) => a.directory.includes('staging'));
    tf = { solver: s.name, account: (staging ?? accounts[0])?.name ?? '', name: s.domains[0]?.replace(/^\*?\./, '') ?? '' };
  }
  async function runTest(e: Event) {
    e.preventDefault();
    if (!tf) return;
    busy = true;
    result = null;
    const t = { ...tf };
    try {
      result = (await followOrder(() => api.post<OrderResult>(`/v1/acme/solvers/${enc(t.solver)}/test?wait=30s`, { account: t.account, name: t.name.trim() }))).order;
    } catch (err) {
      toastError(err);
    } finally {
      busy = false;
    }
  }
</script>

<FeatureOff name="acme">Ordering public certificates is turned off. The ones you have keep renewing, and their solvers can still be edited here.</FeatureOff>
{#if loaded}
  <div class="col" style="max-width:860px;gap:16px">
    <div class="card">
      <div class="row head">
        <div class="grow"><h2>Accounts at public CAs</h2>
          <p class="faint small">Certificates that browsers trust are ordered through an account, for example at Let's Encrypt. Its key is stored encrypted and never shown.</p></div>
        <button class="btn sm" disabled={!featureOn('acme')} onclick={() => { af = { ...emptyAccount }; dir = null; agreed = false; }}><Icon name="plus" size={13} /> Add account</button>
      </div>
      {#each accounts as a (a.id)}
        <div class="item row">
          <div class="grow col" style="gap:2px;min-width:0">
            <b class="mono">{a.name}</b>
            <span class="faint small ellipsis">{presetURL[a.directory] ?? a.directory}{a.contact ? ` · ${a.contact}` : ''}</span>
          </div>
          <span class="faint small nowrap">{a.certs} certificate{a.certs === 1 ? '' : 's'}</span>
          <button class="btn ghost icon sm" title={a.certs ? 'In use by certificates' : 'Delete'} aria-label="Delete account {a.name}" disabled={a.certs > 0} onclick={() => deleteAccount(a)}><Icon name="trash" size={13} /></button>
        </div>
      {:else}
        <p class="faint small none">No accounts yet. Start with Let's Encrypt staging to try your setup without its rate limits.</p>
      {/each}
    </div>

    <div class="card">
      <div class="row head">
        <div class="grow"><h2>Solvers</h2>
          <p class="faint small">How CECI proves to the CA that you control a name. Without a solver, CECI answers over HTTP on port 80. A DNS solver also works for internal names and wildcards.</p></div>
        <button class="btn sm" disabled={!featureOn('acme')} onclick={() => { sf = { ...emptySolver }; sfEnvKeys = []; }}><Icon name="plus" size={13} /> Add solver</button>
      </div>
      {#each solvers as s (s.id)}
        <div class="item row">
          <div class="grow col" style="gap:2px;min-width:0">
            <span><b class="mono">{s.name}</b> <span class="badge">{solverKinds[s.kind]}</span></span>
            <span class="faint small ellipsis">{s.domains.length ? `only ${s.domains.join(', ')}` : 'any name'}{s.server ? ` · ${s.server}` : ''}{s.command ? ` · ${s.command}` : ''}</span>
          </div>
          <span class="faint small nowrap">{s.certs} certificate{s.certs === 1 ? '' : 's'}</span>
          <button class="btn sm" onclick={() => openTest(s)} disabled={!accounts.length} title={accounts.length ? '' : 'Add an account first'}><Icon name="play" size={12} /> Dry run</button>
          <button class="btn ghost icon sm" title="Edit" aria-label="Edit solver {s.name}" onclick={() => editSolver(s)}><Icon name="edit" size={13} /></button>
          <button class="btn ghost icon sm" title={s.certs ? 'In use by certificates' : 'Delete'} aria-label="Delete solver {s.name}" disabled={s.certs > 0} onclick={() => deleteSolver(s)}><Icon name="trash" size={13} /></button>
        </div>
      {:else}
        <p class="faint small none">No solvers. You need one for wildcards and for names the internet cannot reach.</p>
      {/each}
    </div>
  </div>
{/if}

{#if af}
  <Modal title="Add an account" onclose={() => (af = null)} width={560}>
    <form id="acme-account" class="form-grid" onsubmit={saveAccount}>
      <label class="field full">Certificate authority
        <select class="input" bind:value={af.preset} onchange={pickPreset}>
          {#each presets as p}<option value={p.id}>{p.label}</option>{/each}
        </select>
      </label>
      {#if !af.preset}
        <label class="field full">Directory URL
          <input class="input mono" type="url" bind:value={af.url} oninput={() => { dir = null; agreed = false; }} required placeholder="https://acme.example.com/directory" />
        </label>
      {/if}
      <label class="field">Name in CECI <input class="input mono" bind:value={af.name} required pattern="[A-Za-z0-9][A-Za-z0-9._\-]*" /></label>
      <label class="field">Contact e-mail <input class="input" type="email" bind:value={af.contact} placeholder="optional; the CA stores it" /></label>
      {#if dir}
        {#if dir.external_account_required || !af.preset}
          <label class="field">EAB key id <span class="hint">{dir.external_account_required ? 'from your account at this CA' : 'only if this CA asks for it'}</span><input class="input mono" bind:value={af.eab_kid} required={dir.external_account_required} /></label>
          <label class="field">EAB HMAC key <span class="hint">used once, not stored</span><input class="input mono" type="password" autocomplete="off" bind:value={af.eab_hmac} required={dir.external_account_required} /></label>
        {/if}
        {#if dir.terms}
          <label class="check full"><input type="checkbox" bind:checked={agreed} required /> <span>I agree to the CA's <a href={dir.terms} target="_blank" rel="noopener noreferrer">terms of service</a></span></label>
        {/if}
      {/if}
    </form>
    {#snippet footer()}
      <button class="btn" onclick={() => (af = null)}>Cancel</button>
      <button class="btn primary" form="acme-account" disabled={busy || (!!dir?.terms && !agreed)}>{dir ? (busy ? 'Registering…' : 'Register') : busy ? 'Asking the CA…' : 'Continue'}</button>
    {/snippet}
  </Modal>
{/if}

{#if sf}
  <Modal title={sf.old ? `Edit ${sf.old}` : 'Add a solver'} onclose={() => (sf = null)} width={620}>
    <form id="acme-solver" class="form-grid" onsubmit={saveSolver}>
      <label class="field">Name <input class="input mono" bind:value={sf.name} required disabled={!!sf.old} pattern="[A-Za-z0-9][A-Za-z0-9._\-]*" placeholder="internal-dns" /></label>
      <label class="field">Kind
        <select class="input" bind:value={sf.kind}>
          {#each Object.entries(solverKinds) as [id, label]}<option value={id}>{label}</option>{/each}
        </select>
      </label>
      <label class="field full">Domains it may answer for
        <input class="input mono" bind:value={sf.domains} placeholder="example.com" />
        <span class="hint">These and the names below them. Empty: any name.</span>
      </label>
      {#if sf.kind === 'dns-01-rfc2136'}
        <label class="field">Primary DNS server <input class="input mono" bind:value={sf.server} required placeholder="10.0.0.53:53" /></label>
        <label class="field">Zone <input class="input mono" bind:value={sf.zone} required placeholder="example.com" /></label>
        <label class="field">TSIG key name <input class="input mono" bind:value={sf.tsig_name} required placeholder="ceci-key" /></label>
        <label class="field">TSIG algorithm
          <select class="input" bind:value={sf.tsig_algorithm}><option>hmac-sha256</option><option>hmac-sha512</option></select>
        </label>
        <label class="field full">TSIG secret
          <input class="input mono" type="password" autocomplete="off" bind:value={sf.tsig_secret} required={!sf.old} placeholder={sf.old ? 'unchanged' : 'base64, as in the BIND key file'} />
        </label>
      {:else if sf.kind === 'dns-01-hook'}
        <label class="field full">Command
          <input class="input mono" bind:value={sf.command} required placeholder="/etc/ceci/hooks/dns-api.sh" />
          <span class="hint">An absolute path on the CECI server. It runs with CECI_ACME_ACTION (present or cleanup), CECI_ACME_FQDN and CECI_ACME_VALUE set.</span>
        </label>
        <label class="field">Arguments <span class="hint">one per line</span><textarea class="input mono" rows="3" bind:value={sf.args}></textarea></label>
        <label class="field">Secret environment <span class="hint">KEY=value, one per line; stored encrypted</span>
          <textarea class="input mono" rows="3" bind:value={sf.env} placeholder={sfEnvKeys.length ? `unchanged: ${sfEnvKeys.join(', ')}` : 'DNS_API_TOKEN=…'}></textarea>
        </label>
      {/if}
      {#if sf.kind !== 'http-01'}
        <label class="field">Check these nameservers <input class="input mono" bind:value={sf.nameservers} placeholder="the zone's own" /></label>
        <label class="field">Wait for DNS up to <input class="input" bind:value={sf.propagation_timeout} placeholder="3m" /></label>
      {/if}
    </form>
    {#snippet footer()}
      <button class="btn" onclick={() => (sf = null)}>Cancel</button>
      <button class="btn primary" form="acme-solver" disabled={busy}>Save</button>
    {/snippet}
  </Modal>
{/if}

{#if tf}
  <Modal title={`Dry run of ${tf.solver}`} onclose={() => (tf = null)} width={520}>
    <form id="acme-test" class="form-grid" onsubmit={runTest}>
      <p class="full muted" style="margin:0">CECI proves control of one name to the CA and stops there. No certificate is issued. A staging account keeps this out of the real rate limits.</p>
      <label class="field">Account
        <select class="input" bind:value={tf.account}>{#each accounts as a (a.id)}<option>{a.name}</option>{/each}</select>
      </label>
      <label class="field">DNS name <input class="input mono" bind:value={tf.name} required placeholder="test.example.com" /></label>
      {#if busy}<p class="full muted" style="margin:0" role="status">Waiting for the CA. DNS changes can take a few minutes.</p>{/if}
      {#if result}
        <p class="full res" class:bad={result.status !== 'valid'} role="status">
          {#if result.status === 'valid'}<Icon name="check" size={14} /> The solver works for {result.names.join(', ')}.{:else}<b>It did not work.</b> {result.problem}{/if}
        </p>
      {/if}
    </form>
    {#snippet footer()}
      <button class="btn" onclick={() => (tf = null)}>Close</button>
      <button class="btn primary" form="acme-test" disabled={busy}>{busy ? 'Testing…' : 'Test'}</button>
    {/snippet}
  </Modal>
{/if}

<style>
  h2 { margin: 0 0 4px; }
  .head { align-items: flex-start; }
  .head p { margin: 0; }
  .item { padding: 10px 0; border-top: 1px solid var(--line); }
  .head + .item { margin-top: 12px; }
  .none { margin: 12px 0 0; }
  .res { margin: 0; color: var(--ok); overflow-wrap: anywhere; }
  .res.bad { color: var(--err); }
</style>
