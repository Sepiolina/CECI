<script lang="ts">
  import { onMount } from 'svelte';
  import { api, ApiError, enc, type AuditSettings, type Env, type Me, type Perm, type PrincipalInfo, type RoleInfo, type TokenInfo, scoped } from '../lib/api';
  import { link } from '../lib/router.svelte';
  import { ask, can, currentProject, envs, featureOn, loadEnvs, loadProjects, projects, session, setMe, toast, toastError, toggleTheme, ui } from '../lib/state.svelte';
  import { ago, bytes, copy } from '../lib/util';
  import Icon from '../lib/components/Icon.svelte';
  import Switch from '../lib/components/Switch.svelte';
  import Modal from '../lib/components/Modal.svelte';
  import SettingsNotify from './SettingsNotify.svelte';
  import SettingsBackups from './SettingsBackups.svelte';
  import SettingsLicense from './SettingsLicense.svelte';
  import SettingsACME from './SettingsACME.svelte';
  import SettingsFeatures from './SettingsFeatures.svelte';
  import TwoFactor from '../lib/components/TwoFactor.svelte';
  import Passkeys from '../lib/components/Passkeys.svelte';

  let { tab }: { tab: string } = $props();

  const tabs = $derived([
    { id: 'environments', label: 'Environments', show: !!projects.current },
    { id: 'access', label: 'Services & tokens', show: true },
    { id: 'audit', label: 'Audit & retention', show: can('audit') },
    { id: 'notifications', label: 'Notifications', show: can('admin') },
    { id: 'features', label: 'Features', show: can('owner') },
    { id: 'acme', label: 'ACME', show: can('owner') && (featureOn('acme') || tab === 'acme') },
    { id: 'backups', label: 'Backups', show: can('owner') },
    { id: 'license', label: 'License', show: true },
    { id: 'account', label: 'Account', show: true },
    { id: 'about', label: 'About', show: true },
  ]);

  // ---------- environments ----------
  let newEnv = $state({ name: '', color: '#22c55e', protected: false });

  async function createEnv(e: Event) {
    e.preventDefault();
    try {
      await api.post('/v1/envs', newEnv);
      toast(`Created environment ${newEnv.name}`);
      newEnv = { name: '', color: '#22c55e', protected: false };
      loadEnvs(); loadProjects();
    } catch (err) { toastError(err); }
  }

  async function patchEnv(name: string, body: Record<string, unknown>) {
    try {
      await api.patch(`/v1/envs/${enc(name)}`, body);
      await loadEnvs(); loadProjects();
    } catch (err) { toastError(err); }
  }

  async function toggleProtected(name: string, prot: boolean) {
    let reason = '';
    if (!prot) {
      const r = await ask({ title: `Unprotect ${name}?`, message: 'Changes will no longer require a reason.', confirm: 'Unprotect', danger: true, input: { label: 'Reason', required: true } });
      if (r === null) return;
      reason = r;
    }
    await patchEnv(name, { protected: prot, reason });
  }

  // ---------- network policy ----------
  let netEdit = $state<{ env: Env; allow: string; deny: string; automap: string; mtls: boolean; reason: string } | null>(null);

  function openNet(e: Env) {
    const p = e.network_policy;
    netEdit = { env: e, allow: (p?.allow_cidrs ?? []).join('\n'), deny: (p?.deny_cidrs ?? []).join('\n'), automap: (p?.auto_map_cidrs ?? []).join('\n'), mtls: !!p?.require_mtls, reason: '' };
  }

  function netSummary(e: Env) {
    const p = e.network_policy;
    if (!p || (!p.allow_cidrs?.length && !p.deny_cidrs?.length && !p.require_mtls && !p.auto_map_cidrs?.length)) return 'anywhere';
    const parts = [];
    if (p.allow_cidrs?.length) parts.push(`${p.allow_cidrs.length} allowed range${p.allow_cidrs.length === 1 ? '' : 's'}`);
    if (p.deny_cidrs?.length) parts.push(`${p.deny_cidrs.length} denied`);
    if (p.require_mtls) parts.push('mTLS only');
    if (p.auto_map_cidrs?.length) parts.push('auto-map');
    return parts.join(' · ');
  }

  async function saveNet(ev: Event) {
    ev.preventDefault();
    if (!netEdit) return;
    const lines = (s: string) => s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
    try {
      await api.patch(`/v1/envs/${enc(netEdit.env.name)}`, {
        network_policy: { allow_cidrs: lines(netEdit.allow), deny_cidrs: lines(netEdit.deny), auto_map_cidrs: lines(netEdit.automap), require_mtls: netEdit.mtls },
        reason: netEdit.reason,
      });
      toast(`Network policy of ${netEdit.env.name} saved`);
      netEdit = null;
      await loadEnvs();
    } catch (err) { toastError(err); }
  }

  async function toggleFourEyes(name: string, on: boolean) {
    let reason = '';
    if (!on) {
      const r = await ask({ title: `Turn off four-eyes for ${name}?`, message: 'Config changes will apply without a second person.', confirm: 'Turn off', danger: true, input: { label: 'Reason', required: true } });
      if (r === null) return;
      reason = r;
    }
    await patchEnv(name, { four_eyes: on, reason });
  }

  async function resetTotp(p: PrincipalInfo) {
    const ok = await ask({ title: `Reset two-factor sign-in for ${p.name}?`, message: 'Use this when they lost their phone and recovery codes. They are signed out and can sign in with their password, then set it up again.', confirm: 'Reset', danger: true });
    if (ok === null) return;
    try {
      await api.patch(`/v1/principals/${p.id}`, { reset_totp: true });
      toast(`Two-factor sign-in reset for ${p.name}`);
    } catch (e) { toastError(e); }
  }

  async function renameEnv(name: string) {
    const n = await ask({ title: `Rename ${name}`, message: 'Tokens and role scopes that mention the old name will no longer match it.', confirm: 'Rename', input: { label: 'New name', value: name, required: true } });
    if (n && n !== name) patchEnv(name, { name: n });
  }

  async function move(i: number, dir: -1 | 1) {
    const list = [...envs.list];
    const j = i + dir;
    if (j < 0 || j >= list.length) return;
    [list[i], list[j]] = [list[j], list[i]];
    for (let k = 0; k < list.length; k++) if (list[k].position !== k + 1) await api.patch(`/v1/envs/${enc(list[k].name)}`, { position: k + 1 }).catch(toastError);
    loadEnvs(); loadProjects();
  }

  async function deleteEnv(name: string, prot: boolean) {
    const r = await ask({
      title: `Delete environment ${name}?`,
      message: 'All configs, versions, collections and keys in it are deleted. Type the name to confirm.',
      danger: true, confirm: 'Delete environment', input: { label: 'Environment name', match: name },
    });
    if (r === null) return;
    let reason = '';
    if (prot) {
      const rr = await ask({ title: 'Reason', message: `${name} is protected.`, confirm: 'Delete', danger: true, input: { label: 'Reason', required: true } });
      if (rr === null) return;
      reason = rr;
    }
    try {
      await api.del(`/v1/envs/${enc(name)}?confirm=${enc(name)}&reason=${enc(reason)}`);
      toast(`Deleted ${name}`);
      loadEnvs(); loadProjects();
    } catch (err) { toastError(err); }
  }

  // ---------- access ----------
  let principals = $state<PrincipalInfo[]>([]);
  let tokens = $state<TokenInfo[]>([]);
  let svcOpen = $state(false);
  let svc = $state({ kind: 'service', name: '', role: 'service', scope: '', password: '' });
  let tokOpen = $state(false);
  let tok = $state({ principal_id: 0, name: '', ttl: '', scopes: '' });
  let issued = $state<{ token: string; info: TokenInfo } | null>(null);

  async function loadAccess() {
    try {
      tokens = await api.get<TokenInfo[]>('/v1/tokens');
      if (can('admin')) principals = await api.get<PrincipalInfo[]>('/v1/principals');
    } catch (e) { toastError(e); }
    if (can('admin')) loadRoles();
  }

  // ---------- roles (RFC-005 section 10.2) ----------
  const allPerms: { perm: Perm; hint: string }[] = [
    { perm: 'read', hint: 'list and read, secrets masked' },
    { perm: 'reveal', hint: 'read secret values' },
    { perm: 'write', hint: 'change configs and collections' },
    { perm: 'admin', hint: 'environments, principals, tokens, settings' },
    { perm: 'audit', hint: 'read the audit log' },
    { perm: 'use', hint: 'carry licensed features (feature/…)' },
    { perm: 'sign', hint: 'code signing' },
  ];
  let roles = $state<RoleInfo[]>([]);
  const customRoles = $derived(roles.filter((r) => !r.builtin));
  let roleEdit = $state<{ name: string; description: string; perms: Perm[]; isNew: boolean } | null>(null);

  async function loadRoles() {
    try {
      roles = (await api.get<{ roles: RoleInfo[] }>('/v1/roles')).roles;
    } catch { roles = []; } // only admins of everything may list roles
  }

  function openRole(r?: RoleInfo) {
    roleEdit = r ? { name: r.name, description: r.description, perms: [...r.perms], isNew: false } : { name: '', description: '', perms: ['read'], isNew: true };
  }

  function togglePerm(p: Perm, on: boolean) {
    if (!roleEdit) return;
    roleEdit.perms = on ? [...roleEdit.perms.filter((x) => x !== p), p] : roleEdit.perms.filter((x) => x !== p);
  }

  async function saveRole(e: Event) {
    e.preventDefault();
    if (!roleEdit) return;
    const r = roleEdit;
    try {
      if (r.isNew) await api.post('/v1/roles', { name: r.name, description: r.description, perms: r.perms });
      else await api.patch(`/v1/roles/${enc(r.name)}`, { description: r.description, perms: r.perms });
      toast(r.isNew ? `Created role ${r.name}` : `Saved role ${r.name}`);
      roleEdit = null;
      loadRoles();
    } catch (err) { toastError(err); }
  }

  async function deleteRole(r: RoleInfo) {
    const ok = await ask({ title: `Delete role "${r.name}"?`, message: 'Only a role that nothing is bound to can be deleted.', confirm: 'Delete', danger: true });
    if (ok === null) return;
    try {
      await api.del(`/v1/roles/${enc(r.name)}`);
      toast(`Deleted role ${r.name}`);
      loadRoles();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        const who = (err.body.bindings ?? []).map((b: { principal: string; scope: string }) => `${b.principal} @ ${b.scope}`);
        const groups = (err.body.group_bindings ?? []).map((g: string) => `group ${g} (config file)`);
        toast(`Still bound: ${[...who, ...groups].join(', ')}`, 'err');
      } else toastError(err);
    }
  }

  function openSvc(kind: 'service' | 'user') {
    svc = { kind, name: '', role: kind === 'service' ? 'service' : 'editor', scope: kind === 'service' ? `proj/${projects.current}/env/${envs.list[0]?.name ?? 'dev'}/**` : '*', password: '' };
    svcOpen = true;
  }

  async function createPrincipal(e: Event) {
    e.preventDefault();
    try {
      const r = await api.post<{ id: number }>('/v1/principals', {
        kind: svc.kind, name: svc.name, password: svc.kind === 'user' ? svc.password : '',
        bindings: [{ role: svc.role, scope: svc.scope || '*' }],
      });
      svcOpen = false;
      toast(`Created ${svc.kind} ${svc.name}`);
      await loadAccess();
      if (svc.kind === 'service') openTok(r.id, `${svc.name}-token`);
    } catch (err) { toastError(err); }
  }

  function openTok(pid = session.me!.principal.id, name = '') {
    tok = { principal_id: pid, name, ttl: '', scopes: '' };
    tokOpen = true;
  }

  async function createTok(e: Event) {
    e.preventDefault();
    try {
      issued = await api.post('/v1/tokens', {
        principal_id: tok.principal_id, name: tok.name, ttl: tok.ttl,
        scopes: tok.scopes.split(/[\s,]+/).filter(Boolean),
      });
      tokOpen = false;
      loadAccess();
    } catch (err) { toastError(err); }
  }

  async function revoke(t: TokenInfo) {
    const ok = await ask({ title: `Revoke token "${t.name}"?`, message: `Anything using it (${t.principal_name}) stops working immediately.`, confirm: 'Revoke', danger: true });
    if (ok === null) return;
    try {
      await api.del(`/v1/tokens/${t.id}`);
      toast('Token revoked');
      loadAccess();
    } catch (e) { toastError(e); }
  }

  async function togglePrincipal(p: PrincipalInfo) {
    try {
      await api.patch(`/v1/principals/${p.id}`, { disabled: !p.disabled });
      loadAccess();
    } catch (e) { toastError(e); }
  }

  async function deletePrincipal(p: PrincipalInfo) {
    const ok = await ask({ title: `Delete ${p.kind} ${p.name}?`, message: 'Its tokens and sessions are removed too.', confirm: 'Delete', danger: true, input: { label: 'Name', match: p.name } });
    if (ok === null) return;
    try {
      await api.del(`/v1/principals/${p.id}`);
      loadAccess();
    } catch (e) { toastError(e); }
  }

  const services = $derived(principals.filter((p) => p.kind === 'service'));
  const users = $derived(principals.filter((p) => p.kind === 'user'));

  // ---------- audit ----------
  let as = $state<AuditSettings | null>(null);
  async function loadAudit() {
    try { as = await api.get<AuditSettings>('/v1/settings/audit'); } catch (e) { toastError(e); }
  }
  async function saveAudit(e: Event) {
    e.preventDefault();
    try {
      as = await api.put<AuditSettings>('/v1/settings/audit', { ...as, max_rows: Number(as!.max_rows) || 0 });
      toast('Audit settings saved');
    } catch (err) { toastError(err); }
  }
  async function pruneNow() {
    try {
      const r = await api.post<{ deleted: Record<string, number> }>('/v1/audit/prune');
      const n = (r.deleted.event ?? 0) + (r.deleted.read ?? 0);
      toast(n ? `Pruned ${n} old rows` : 'Nothing to prune');
    } catch (e) { toastError(e); }
  }

  // ---------- account ----------
  let pw = $state({ current: '', next: '', repeat: '' });
  async function changePw(e: Event) {
    e.preventDefault();
    if (pw.next !== pw.repeat) return toast('New passwords do not match', 'err');
    try {
      setMe(await api.post<Me>('/v1/auth/password', { current: pw.current, new: pw.next }));
      pw = { current: '', next: '', repeat: '' };
      toast('Password changed. Other sessions were signed out.');
    } catch (err) { toastError(err); }
  }

  // ---------- about ----------
  let info = $state<Record<string, any> | null>(null);

  onMount(() => {
    loadAccess();
    if (can('audit')) loadAudit();
    api.get('/v1/info').then((i) => (info = i), () => {});
  });

  const example = $derived(
    issued
      ? `export CECI_TOKEN='${issued.token}'\n\n# read a config as .env\ncurl -H "Authorization: Bearer $CECI_TOKEN" \\\n  ${location.origin}${scoped(`/v1/envs/${envs.list[0]?.name ?? 'dev'}/configs/api.env`)}?format=dotenv\n\n# write a key\ncurl -X PUT -H "Authorization: Bearer $CECI_TOKEN" -d '{"value": 1}' \\\n  ${location.origin}${scoped(`/v1/envs/${envs.list[0]?.name ?? 'dev'}/kv/my-collection/my-key`)}`
      : '',
  );
</script>

<div class="page">
  <div class="page-head"><h1>Settings</h1></div>
  <div class="tabs">
    {#each tabs.filter((t) => t.show) as t}<a href="/settings/{t.id}" use:link class:on={tab === t.id}>{t.label}</a>{/each}
  </div>

  {#if tab === 'environments'}
    <p class="faint small">Environments of <b>{currentProject()?.title ?? projects.current}</b>. Every project has its own; switch projects in the sidebar.</p>
    <div class="card flush">
      <table class="t">
        <thead><tr><th></th><th>Name</th><th>Color</th><th>Protected</th><th>Four-eyes</th><th>Reachable from</th><th>Contents</th><th></th></tr></thead>
        <tbody>
          {#each envs.list as e, i (e.id)}
            <tr>
              <td class="nowrap" style="width:60px">
                {#if can('admin')}
                  <button class="btn ghost icon sm" onclick={() => move(i, -1)} disabled={i === 0} aria-label="Move up"><Icon name="up" size={13} /></button>
                  <button class="btn ghost icon sm" onclick={() => move(i, 1)} disabled={i === envs.list.length - 1} aria-label="Move down"><Icon name="down" size={13} /></button>
                {/if}
              </td>
              <td><span class="row"><span class="dot" style="background:{e.color || 'var(--text-3)'}"></span><b>{e.name}</b></span></td>
              <td><input type="color" aria-label="Color of {e.name}" value={e.color || '#888888'} disabled={!can('admin')} onchange={(ev) => patchEnv(e.name, { color: ev.currentTarget.value })} /></td>
              <td><label class="check"><Switch size="sm" label="Protect {e.name}" checked={e.protected} disabled={!can('admin')} onchange={(on) => toggleProtected(e.name, on)} /> <span class:faint={!e.protected}>{e.protected ? 'reason required' : 'off'}</span></label></td>
              <td><label class="check" title="Config changes wait until a second person approves them (Approvals)"><Switch size="sm" label="Four-eyes for {e.name}" checked={!!e.four_eyes} disabled={!can('admin')} onchange={(on) => toggleFourEyes(e.name, on)} /> <span class:faint={!e.four_eyes}>{e.four_eyes ? 'on' : 'off'}</span></label></td>
              <td>
                {#if can('admin')}<button class="btn ghost sm" onclick={() => openNet(e)}><Icon name="lock" size={12} /> {netSummary(e)}</button>
                {:else}<span class="faint small">{netSummary(e)}</span>{/if}
              </td>
              <td class="faint small">{e.configs} config{e.configs === 1 ? '' : 's'} · {e.collections} collection{e.collections === 1 ? '' : 's'}</td>
              <td style="text-align:right" class="nowrap">
                {#if can('admin')}
                  <button class="btn sm" onclick={() => renameEnv(e.name)}><Icon name="edit" size={13} /> Rename</button>
                  <button class="btn sm danger" aria-label="Delete {e.name}" title="Delete" onclick={() => deleteEnv(e.name, e.protected)}><Icon name="trash" size={13} /></button>
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    {#if can('admin')}
      <form class="card row wrap" style="margin-top:14px" onsubmit={createEnv}>
        <b>New environment</b>
        <input class="input mono" placeholder="name (e.g. test, eu-prod)" aria-label="Name" bind:value={newEnv.name} required pattern="[a-z0-9][a-z0-9\-]*" />
        <input type="color" aria-label="Color" bind:value={newEnv.color} />
        <label class="check"><input type="checkbox" bind:checked={newEnv.protected} /> Protected</label>
        <button class="btn primary"><Icon name="plus" /> Create</button>
      </form>
      <p class="faint small">Protected environments require a reason for every change; it is recorded in the audit log. "Reachable from" limits which addresses (and whether only mTLS clients) can read or change an environment's configs and collections.</p>
    {/if}

  {:else if tab === 'access'}
    {#if can('admin')}
      <section style="margin-bottom:24px">
        <div class="row" style="margin-bottom:8px">
          <h2 style="margin:0">Services</h2>
          <span class="faint small">Machine identities for your microservices. They authenticate with an API token or an mTLS client certificate.</span>
          <button class="btn primary right" onclick={() => openSvc('service')}><Icon name="plus" /> New service</button>
        </div>
        <div class="card flush">
          <table class="t">
            <thead><tr><th>Name</th><th>Access</th><th>Tokens</th><th></th></tr></thead>
            <tbody>
              {#each services as p (p.id)}
                <tr>
                  <td><Icon name="bot" size={14} /> <b>{p.name}</b> {#if p.disabled}<span class="badge err">disabled</span>{/if}</td>
                  <td>{#each p.bindings as b}<span class="badge">{b.role} @ <code>{b.scope}</code></span> {/each}{#each p.group_bindings ?? [] as b}<span class="badge info" title="From the sign-in provider's groups ({(p.groups ?? []).join(', ')}); refreshed at every sign-in">{b.role} @ <code>{b.scope}</code> · group</span> {/each}{#if p.oidc}<span class="badge" title="Signs in through single sign-on">SSO</span>{/if}</td>
                  <td class="faint">{tokens.filter((t) => t.principal_id === p.id).length}</td>
                  <td class="nowrap" style="text-align:right">
                    <button class="btn sm" onclick={() => openTok(p.id, `${p.name}-token`)}><Icon name="key" size={13} /> New token</button>
                    <a class="btn sm" href="/certificates?issue={enc(p.name)}" use:link title="Issue an mTLS client certificate"><Icon name="cert" size={13} /> Certificate</a>
                    <button class="btn sm" onclick={() => togglePrincipal(p)}>{p.disabled ? 'Enable' : 'Disable'}</button>
                    <button class="btn sm danger" aria-label="Delete {p.name}" title="Delete" onclick={() => deletePrincipal(p)}><Icon name="trash" size={13} /></button>
                  </td>
                </tr>
              {:else}
                <tr><td colspan="4" class="faint" style="padding:16px">No services yet. The easiest way: open a project and click <b>Connect an app</b>.</td></tr>
              {/each}
            </tbody>
          </table>
        </div>
      </section>
    {/if}

    <section style="margin-bottom:24px">
      <div class="row" style="margin-bottom:8px">
        <h2 style="margin:0">API tokens</h2>
        <button class="btn right" onclick={() => openTok()}><Icon name="plus" /> Personal token</button>
      </div>
      <div class="card flush">
        <table class="t">
          <thead><tr><th>Name</th><th>Belongs to</th><th>Scopes</th><th>Expires</th><th>Last used</th><th></th></tr></thead>
          <tbody>
            {#each tokens as t (t.id)}
              <tr>
                <td><b>{t.name}</b> <span class="faint small mono">{t.id}</span></td>
                <td>{t.principal_name}</td>
                <td>{#each t.scopes as s}<span class="badge"><code>{s}</code></span> {:else}<span class="faint small">all of {t.principal_name}'s access</span>{/each}</td>
                <td class="small">{t.expires_at ? new Date(t.expires_at).toLocaleDateString() : 'never'}</td>
                <td class="faint small">{ago(t.last_used_at)}</td>
                <td style="text-align:right"><button class="btn sm danger" onclick={() => revoke(t)}>Revoke</button></td>
              </tr>
            {:else}
              <tr><td colspan="6" class="faint" style="padding:16px">No tokens.</td></tr>
            {/each}
          </tbody>
        </table>
      </div>
    </section>

    {#if can('admin')}
      <section>
        <div class="row" style="margin-bottom:8px">
          <h2 style="margin:0">Users</h2>
          <span class="faint small">Only needed when someone else joins you. People can also sign in through your own OIDC server: set it up under <code>auth.oidc</code> in <code>ceci.yaml</code>.</span>
          <button class="btn right" onclick={() => openSvc('user')}><Icon name="plus" /> Add user</button>
        </div>
        <div class="card flush">
          <table class="t">
            <tbody>
              {#each users as p (p.id)}
                <tr>
                  <td><Icon name="user" size={14} /> <b>{p.name}</b> {#if p.id === session.me?.principal.id}<span class="badge accent">you</span>{/if} {#if p.disabled}<span class="badge err">disabled</span>{/if}</td>
                  <td>{#each p.bindings as b}<span class="badge">{b.role} @ <code>{b.scope}</code></span> {/each}{#each p.group_bindings ?? [] as b}<span class="badge info" title="From the sign-in provider's groups ({(p.groups ?? []).join(', ')}); refreshed at every sign-in">{b.role} @ <code>{b.scope}</code> · group</span> {/each}{#if p.oidc}<span class="badge" title="Signs in through single sign-on">SSO</span>{/if}</td>
                  <td style="text-align:right" class="nowrap">
                    {#if p.id !== session.me?.principal.id}
                      {#if can('owner') && p.kind === 'user' && p.has_password && p.name !== session.me?.principal.name}
                        <button class="btn sm" title="Lost phone: remove their two-factor sign-in so they can set it up again" onclick={() => resetTotp(p)}>Reset 2FA</button>
                      {/if}
                      <button class="btn sm" onclick={() => togglePrincipal(p)}>{p.disabled ? 'Enable' : 'Disable'}</button>
                      <button class="btn sm danger" aria-label="Delete {p.name}" title="Delete" onclick={() => deletePrincipal(p)}><Icon name="trash" size={13} /></button>
                    {/if}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </section>
    {/if}

    {#if can('admin') && roles.length}
      <section style="margin-top:24px">
        <div class="row" style="margin-bottom:8px">
          <h2 style="margin:0">Roles</h2>
          <span class="faint small">A role is a set of permissions; a binding gives it to someone on a scope. Roles that grant admin or sign can only be changed by an owner.</span>
          <button class="btn right" onclick={() => openRole()}><Icon name="plus" /> New role</button>
        </div>
        <div class="card flush">
          <table class="t">
            <thead><tr><th>Role</th><th>Permissions</th><th>Bound</th><th></th></tr></thead>
            <tbody>
              {#each roles as r (r.name)}
                <tr>
                  <td><b>{r.name}</b> {#if r.builtin}<span class="badge">built-in</span>{/if}{#if r.description}<div class="faint small">{r.description}</div>{/if}</td>
                  <td>{#each r.perms as p}<span class="badge" class:warn={p === 'admin' || p === 'sign'}>{p}</span> {/each}</td>
                  <td class="faint">{r.bindings}</td>
                  <td style="text-align:right" class="nowrap">
                    {#if !r.builtin}
                      <button class="btn sm" onclick={() => openRole(r)}><Icon name="edit" size={13} /> Edit</button>
                      <button class="btn sm danger" aria-label="Delete {r.name}" onclick={() => deleteRole(r)} title={r.bindings ? 'Remove its bindings first' : 'Delete'}><Icon name="trash" size={13} /></button>
                    {/if}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </section>
    {/if}

  {:else if tab === 'audit' && as}
    <form class="card" onsubmit={saveAudit} style="max-width:720px">
      <div class="form-grid">
        <label class="field">Service reads
          <select class="input" bind:value={as.reads} disabled={!can('admin')}>
            <option value="sampled">Sampled (recommended)</option>
            <option value="all">Log every read</option>
            <option value="none">Don't log reads</option>
          </select>
          <span class="hint">Writes, sign-ins, denials and secret reveals are always logged.</span>
        </label>
        <label class="field">Sample window
          <input class="input" bind:value={as.read_sample_window} disabled={!can('admin') || as.reads !== 'sampled'} />
          <span class="hint">First read per service + resource in each window is logged, plus a count of the rest.</span>
        </label>
        <label class="field">Keep events for
          <input class="input" bind:value={as.retention_events} disabled={!can('admin')} />
          <span class="hint">e.g. 365d · 0 = forever</span>
        </label>
        <label class="field">Keep reads for
          <input class="input" bind:value={as.retention_reads} disabled={!can('admin')} />
          <span class="hint">e.g. 30d · 0 = forever</span>
        </label>
        <label class="field">Max rows
          <input class="input" type="number" min="0" bind:value={as.max_rows} disabled={!can('admin')} />
          <span class="hint">0 = no cap. Oldest reads go first, then events.</span>
        </label>
      </div>
      {#if can('admin')}
        <div class="row" style="margin-top:14px">
          <button class="btn primary">Save</button>
          <button type="button" class="btn" onclick={pruneNow}>Apply retention now</button>
          <a class="right small" href="/audit" use:link>Open audit log →</a>
        </div>
      {/if}
    </form>
    <p class="faint small" style="max-width:720px">
      Pruning keeps the hash chain verifiable: before old rows are deleted, the hash of the last deleted row is stored as the new starting
      point. Old rows run hourly; export them first (<code>stream: file:…</code> in <code>ceci.yaml</code>) if you need to keep them longer.
    </p>

  {:else if tab === 'notifications'}
    <SettingsNotify />

  {:else if tab === 'features'}
    <SettingsFeatures />

  {:else if tab === 'acme'}
    <SettingsACME />

  {:else if tab === 'backups'}
    <SettingsBackups />
  {:else if tab === 'license'}
    <SettingsLicense />

  {:else if tab === 'account'}
    <div class="grid cols-3" style="align-items:start">
      <form class="card col" onsubmit={changePw}>
        <h2>Change password</h2>
        <label class="field">Current <input class="input" type="password" bind:value={pw.current} autocomplete="current-password" required /></label>
        <label class="field">New <input class="input" type="password" bind:value={pw.next} autocomplete="new-password" minlength="10" required /></label>
        <label class="field">Repeat <input class="input" type="password" bind:value={pw.repeat} autocomplete="new-password" required /></label>
        <button class="btn primary">Change password</button>
      </form>
      {#if session.me?.totp}
        <div class="card"><TwoFactor /></div>
        <Passkeys />
      {/if}
      <div class="card col">
        <h2>Appearance</h2>
        <button class="btn" onclick={toggleTheme}><Icon name={ui.theme === 'dark' ? 'sun' : 'moon'} /> Switch to {ui.theme === 'dark' ? 'light' : 'dark'}</button>
        <p class="faint small" style="margin:0">Tip: install CECI as an app from your browser's menu for its own window.</p>
      </div>
      <div class="card col">
        <h2>You</h2>
        <div><b>{session.me?.principal.name}</b> <span class="faint small">({session.me?.principal.kind})</span></div>
        {#each session.me?.principal.bindings ?? [] as b}<span class="badge">{b.role} @ <code>{b.scope}</code></span>{/each}
      </div>
    </div>

  {:else if tab === 'about'}
    <div class="card" style="max-width:640px">
      <table class="t">
        <tbody>
          <tr><td class="faint">Version</td><td class="mono">{info?.version}</td></tr>
          <tr><td class="faint">Uptime</td><td>{info ? Math.floor(info.uptime_s / 3600) + 'h ' + Math.floor((info.uptime_s % 3600) / 60) + 'm' : ''}</td></tr>
          <tr><td class="faint">TLS</td><td>{info?.tls ? 'enabled' : 'off for the web UI (set tls.internal or tls.cert_file, or use a TLS reverse proxy)'}</td></tr>
          {#if info?.mtls_listen}<tr><td class="faint">mTLS for services</td><td class="mono">https://{info.mtls_listen}</td></tr>{/if}
          {#if info?.master_key_id}<tr><td class="faint">Master key ID</td><td class="mono">{info.master_key_id}</td></tr>{/if}
          {#if info?.data_dir}<tr><td class="faint">Data directory</td><td class="mono">{info.data_dir}</td></tr>{/if}
          {#if info?.db_bytes}<tr><td class="faint">Database size</td><td>{bytes(info.db_bytes)}</td></tr>{/if}
          <tr><td class="faint">Runtime</td><td class="mono">{info?.go}</td></tr>
        </tbody>
      </table>
    </div>
  {/if}
</div>

{#if svcOpen}
  <Modal title={svc.kind === 'service' ? 'New service' : 'Add user'} onclose={() => (svcOpen = false)}>
    <form id="svcform" class="form-grid" onsubmit={createPrincipal}>
      <label class="field full">Name <input class="input mono" bind:value={svc.name} required placeholder={svc.kind === 'service' ? 'billing' : 'alice'} /></label>
      {#if svc.kind === 'user'}
        <label class="field full">Password <input class="input" type="password" bind:value={svc.password} minlength="10" required /></label>
      {/if}
      <label class="field">Role
        <select class="input" bind:value={svc.role}>
          {#if svc.kind === 'service'}<option value="service">service (read & write data)</option>{/if}
          <option value="viewer">viewer (read, secrets masked)</option>
          <option value="editor">editor (read, write)</option>
          <option value="admin">admin</option>
          {#if session.me?.can.owner && svc.kind === 'user'}<option value="owner">owner</option>{/if}
          <option value="auditor">auditor (audit log only)</option>
          <option value="signer">signer (code signing only)</option>
          {#if customRoles.length}
            <optgroup label="Custom roles">
              {#each customRoles as r}<option value={r.name}>{r.name} ({r.perms.join(', ')})</option>{/each}
            </optgroup>
          {/if}
        </select>
      </label>
      <label class="field">Scope
        <select class="input" bind:value={svc.scope}>
          <option value="*">Everything, all projects</option>
          {#each projects.list as p}
            <optgroup label={p.title}>
              <option value="proj/{p.name}/**">All of {p.title}</option>
              {#each p.envs as e}<option value="proj/{p.name}/env/{e.name}/**">{p.title} › {e.name} only</option>{/each}
            </optgroup>
          {/each}
        </select>
        <span class="hint">Narrow further with token scopes. Tip: the project page's <b>Connect an app</b> does all of this for you.</span>
      </label>
    </form>
    {#snippet footer()}
      <button class="btn" onclick={() => (svcOpen = false)}>Cancel</button>
      <button class="btn primary" form="svcform">Create</button>
    {/snippet}
  </Modal>
{/if}

{#if roleEdit}
  {@const re = roleEdit}
  <Modal title={re.isNew ? 'New role' : `Edit role ${re.name}`} onclose={() => (roleEdit = null)} width={560}>
    <form id="roleform" style="display:grid;gap:12px" onsubmit={saveRole}>
      {#if re.isNew}
        <label class="field">Name <span class="hint">lower-case letters, digits, - and _, e.g. gigi-runtime</span>
          <input class="input mono" bind:value={re.name} required pattern="[a-z][a-z0-9_\-]{'{'}1,31{'}'}" />
        </label>
      {/if}
      <label class="field">Description <input class="input" bind:value={re.description} maxlength="200" placeholder="What it is for" /></label>
      <div class="field">Permissions
        {#each allPerms as p}
          <label class="check"><input type="checkbox" checked={re.perms.includes(p.perm)} onchange={(ev) => togglePerm(p.perm, (ev.currentTarget as HTMLInputElement).checked)} /> <b>{p.perm}</b> <span class="faint small">{p.hint}</span></label>
        {/each}
      </div>
      {#if (re.perms.includes('admin') || re.perms.includes('sign')) && !can('owner')}
        <p class="hint">Only an owner can save a role that grants admin or sign.</p>
      {/if}
      {#if !re.isNew}<p class="faint small">Changes apply to everyone bound to this role from their next request.</p>{/if}
    </form>
    {#snippet footer()}
      <button class="btn" onclick={() => (roleEdit = null)}>Cancel</button>
      <button class="btn primary" form="roleform" disabled={re.perms.length === 0}>{re.isNew ? 'Create' : 'Save'}</button>
    {/snippet}
  </Modal>
{/if}

{#if tokOpen}
  <Modal title="New API token" onclose={() => (tokOpen = false)}>
    <form id="tokform" class="form-grid" onsubmit={createTok}>
      {#if can('admin')}
        <label class="field full">For
          <select class="input" bind:value={tok.principal_id}>
            {#each principals as p}<option value={p.id}>{p.kind === 'service' ? '⚙' : '👤'} {p.name}</option>{/each}
          </select>
        </label>
      {/if}
      <label class="field">Name <input class="input" bind:value={tok.name} placeholder="deploy-server" required /></label>
      <label class="field">Expires after <input class="input" bind:value={tok.ttl} placeholder="never (or 90d)" /></label>
      <label class="field full">Scopes (optional)
        <input class="input mono" bind:value={tok.scopes} placeholder="proj/{projects.current}/env/prod/config/**:reveal" />
        <span class="hint">Narrow the token below its owner's access. Format <code>glob:perm</code>; perms: read, reveal, write, admin, audit, use, sign.</span>
      </label>
    </form>
    {#snippet footer()}
      <button class="btn" onclick={() => (tokOpen = false)}>Cancel</button>
      <button class="btn primary" form="tokform">Create token</button>
    {/snippet}
  </Modal>
{/if}

{#if issued}
  <Modal title="Token created" onclose={() => (issued = null)} width={640}>
    <p class="muted" style="margin-top:0">Copy it now. CECI stores only a hash, so it can't be shown again.</p>
    <div class="row">
      <input class="input mono grow" readonly value={issued.token} />
      <button class="btn primary" onclick={async () => toast((await copy(issued!.token)) ? 'Copied' : 'Copy failed', 'info')}><Icon name="copy" /> Copy</button>
    </div>
    <h3 style="margin-top:16px">Example</h3>
    <pre class="code-block">{example}</pre>
    {#snippet footer()}<button class="btn primary" onclick={() => (issued = null)}>Done</button>{/snippet}
  </Modal>
{/if}

{#if netEdit}
  {@const ne = netEdit}
  <Modal title={`Who can reach ${ne.env.name}`} onclose={() => (netEdit = null)} width={560}>
    <form id="netform" style="display:grid;gap:12px" onsubmit={saveNet}>
      <label class="field">Allowed addresses <span class="hint">one IP or CIDR per line, e.g. 10.0.1.0/24. Empty: any address</span>
        <textarea class="input mono" rows="4" bind:value={ne.allow} placeholder="10.0.1.0/24&#10;203.0.113.7"></textarea>
      </label>
      <label class="field">Denied addresses <span class="hint">always refused, even when also allowed</span>
        <textarea class="input mono" rows="2" bind:value={ne.deny}></textarea>
      </label>
      <label class="check"><input type="checkbox" bind:checked={ne.mtls} /> Only clients with a CECI client certificate (mTLS)</label>
      <label class="field">Auto-map addresses <span class="hint">apps calling from here without naming an environment (<code>/v1/config/app.env</code>) get {ne.env.name}; the most specific range wins</span>
        <textarea class="input mono" rows="2" bind:value={ne.automap} placeholder="10.0.1.0/24"></textarea>
      </label>
      {#if ne.allow.trim() && !ne.mtls}<p class="hint">An IP address is a weak identity. For production, also require mTLS.</p>{/if}
      {#if ne.env.protected}
        <label class="field">Reason <span class="hint">{ne.env.name} is protected</span><input class="input" bind:value={ne.reason} required /></label>
      {/if}
      <p class="faint small">Refused requests get 403 and are recorded in the audit log as <code>ip_denied</code>. Editing this policy is always possible, so you cannot lock yourself out.</p>
    </form>
    {#snippet footer()}
      <button class="btn" onclick={() => (netEdit = null)}>Cancel</button>
      <button class="btn primary" type="submit" form="netform">Save</button>
    {/snippet}
  </Modal>
{/if}
