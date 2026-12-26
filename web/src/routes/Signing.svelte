<script lang="ts">
  import { onMount } from 'svelte';
  import { api, ApiError, type SigningPolicy, type SigningRequest, type SignerCert, type SigningReceipt } from '../lib/api';
  import { ask, currentProject, featureOn, session, toast, toastError } from '../lib/state.svelte';
  import { ago, download, stamp } from '../lib/util';
  import Icon from '../lib/components/Icon.svelte';
  import FeatureOff from '../lib/components/FeatureOff.svelte';

  // Code signing for the current project (RFC-005 section 7): the policy,
  // four-eyes requests waiting for a second person, signer certificates
  // and receipts. Sections the caller may not see are left out.
  let policy = $state<SigningPolicy | null>(null);
  let draft = $state<SigningPolicy>({ enabled: false, four_eyes: false, max_ttl: '' });
  let requests = $state<{ request: SigningRequest; can_decide: boolean }[] | null>(null);
  let signers = $state<SignerCert[] | null>(null);
  let receipts = $state<SigningReceipt[] | null>(null);
  let filter = $state('pending');
  let saving = $state(false);

  const hidden = (e: unknown) => e instanceof ApiError && (e.status === 403 || e.status === 404);
  async function part<T>(fn: () => Promise<T>): Promise<T | null> {
    try {
      return await fn();
    } catch (e) {
      if (!hidden(e)) toastError(e);
      return null;
    }
  }

  async function load() {
    const [p, r, s, a] = await Promise.all([
      part(() => api.get<SigningPolicy>('/v1/signing/policy')),
      part(() => api.get<{ requests: { request: SigningRequest; can_decide: boolean }[] }>(`/v1/signing/requests${filter === 'all' ? '' : '?status=' + filter}`)),
      part(() => api.get<{ certs: SignerCert[] }>('/v1/signing/certs')),
      part(() => api.get<{ artifacts: SigningReceipt[] }>('/v1/signing/artifacts')),
    ]);
    policy = p;
    if (p) draft = { enabled: p.enabled, four_eyes: !!p.four_eyes, max_ttl: p.max_ttl ?? '' };
    requests = r?.requests ?? null;
    signers = s?.certs ?? null;
    receipts = a?.artifacts ?? null;
  }
  onMount(load);

  async function savePolicy() {
    saving = true;
    try {
      const body: SigningPolicy = { enabled: draft.enabled, four_eyes: draft.four_eyes };
      if (draft.max_ttl) body.max_ttl = draft.max_ttl;
      policy = await api.put<SigningPolicy>('/v1/signing/policy', body);
      toast('Signing policy saved');
    } catch (e) {
      toastError(e);
    } finally {
      saving = false;
    }
  }

  function describe(r: SigningRequest): string {
    const b = r.request as Record<string, string>;
    if (r.kind === 'cert') return `signer certificate, ${b.ttl || '1h'}`;
    return `${b.name}${b.version ? ' ' + b.version : ''} · ${b.digest_alg}:${(b.digest || '').slice(0, 16)}…`;
  }

  async function decide(r: SigningRequest, verb: 'approve' | 'reject' | 'cancel') {
    const what = r.kind === 'cert' ? `a signer certificate for ${r.requested_by}` : `${describe(r)} as ${r.requested_by}`;
    const note = await ask({
      title: verb === 'approve' ? `Approve request #${r.id}?` : verb === 'reject' ? `Reject request #${r.id}?` : `Withdraw request #${r.id}?`,
      message: verb === 'approve' ? `CECI signs ${what} now, approved by you. Both of you are named in the audit log.` : 'Nothing is signed.',
      confirm: verb === 'approve' ? 'Approve and sign' : verb === 'reject' ? 'Reject' : 'Withdraw',
      danger: verb !== 'approve',
      input: verb === 'cancel' ? undefined : { label: verb === 'reject' ? 'Why' : 'Note (optional)', required: verb === 'reject' },
    });
    if (note === null) return;
    try {
      await api.post(`/v1/signing/requests/${r.id}/${verb}`, verb === 'cancel' ? undefined : { note });
      toast(verb === 'approve' ? `Signed request #${r.id}` : 'Done');
    } catch (e) {
      toastError(e);
    }
    load();
  }

  async function revoke(kind: 'certs' | 'artifacts', id: string | number, label: string) {
    const reason = await ask({
      title: `Revoke ${label}?`,
      message: 'Verifiers are told at once (trust stream) and stop accepting it. This cannot be undone.',
      confirm: 'Revoke', danger: true,
      input: { label: 'Reason', required: true },
    });
    if (reason === null) return;
    try {
      await api.post(`/v1/signing/${kind}/${id}/revoke`, { reason });
      toast(`Revoked ${label}`);
    } catch (e) {
      toastError(e);
    }
    load();
  }

  async function attestation(a: SigningReceipt) {
    try {
      const body = await api.get<string>(`/v1/signing/artifacts/${a.id}/attestation`, { raw: true });
      download(`receipt-${a.id}.ceciatt`, body, 'application/json');
    } catch (e) {
      toastError(e);
    }
  }

  const badge = (s: string) => ({ pending: 'warn', issued: 'ok', rejected: 'err', cancelled: '', expired: '' })[s] ?? '';
  const mine = (r: SigningRequest) => r.requested_by === session.me?.principal.name;
</script>

<div class="page">
  <div class="row" style="margin-bottom:6px"><h1>Code signing</h1></div>
  <FeatureOff name="code_signing">Code signing is turned off: nothing new can be signed. You can still look things up, reject requests and revoke.</FeatureOff>
  <p class="faint small">
    Signer certificates (the key stays with the signer) and release attestations (CECI signs the digest) for
    <b>{currentProject()?.title ?? ''}</b>. Verify offline with <span class="mono">ceci verify-bundle</span> against
    <a href="/pki/codesign-ca.pem">codesign-ca.pem</a> or <a href="/pki/release-keys.json">release-keys.json</a>.
  </p>

  {#if policy}
    <div class="card" style="margin-bottom:16px">
      <h2>Policy</h2>
      <div class="row wrap" style="gap:18px">
        <label class="row"><input type="checkbox" bind:checked={draft.enabled} /> Signing enabled</label>
        <label class="row"><input type="checkbox" bind:checked={draft.four_eyes} disabled={!draft.enabled} /> Four-eyes: a second person approves every signature</label>
        <label class="row small">Longest signer certificate
          <input class="input" style="width:90px" placeholder="24h" bind:value={draft.max_ttl} />
        </label>
        <button class="btn primary sm right" onclick={savePolicy} disabled={saving}>Save</button>
      </div>
    </div>
  {/if}

  {#if requests}
    <div class="row" style="margin:6px 0 8px">
      <h2>Requests</h2>
      <select class="input right" style="width:auto" aria-label="Show" bind:value={filter} onchange={load}>
        <option value="pending">Waiting</option>
        <option value="all">All</option>
      </select>
    </div>
    <div class="card flush" style="margin-bottom:16px">
      <table class="t">
        <thead><tr><th>#</th><th>What</th><th>By</th><th>Status</th><th></th></tr></thead>
        <tbody>
          {#each requests as { request: r, can_decide } (r.id)}
            <tr>
              <td class="mono faint">{r.id}</td>
              <td>{describe(r)}{#if r.reason}<div class="faint small">{r.reason}</div>{/if}</td>
              <td class="small">{r.requested_by} <span class="faint">({r.requested_by_kind})</span><div class="faint">{ago(r.created_at)}</div></td>
              <td>
                <span class="badge {badge(r.status)}">{r.status}</span>
                {#if r.decided_by}<div class="faint small">by {r.decided_by}{r.decision_note ? `: ${r.decision_note}` : ''}</div>{/if}
                {#if r.status === 'pending'}<div class="faint small">until {stamp(r.expires_at)}</div>{/if}
              </td>
              <td style="text-align:right" class="nowrap">
                {#if can_decide}
                  <button class="btn sm primary" disabled={!featureOn('code_signing')} onclick={() => decide(r, 'approve')}><Icon name="check" size={13} /> Approve</button>
                  <button class="btn sm" onclick={() => decide(r, 'reject')}>Reject</button>
                {:else if r.status === 'pending' && mine(r)}
                  <button class="btn sm" onclick={() => decide(r, 'cancel')}>Withdraw</button>
                {/if}
              </td>
            </tr>
          {:else}
            <tr><td colspan="5" class="faint">{filter === 'pending' ? 'Nothing is waiting for approval.' : 'No requests yet.'}</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}

  {#if signers}
    <h2>Signer certificates</h2>
    <div class="card flush" style="margin-bottom:16px">
      <table class="t">
        <thead><tr><th>Serial</th><th>Signer</th><th>Valid until</th><th>Status</th><th></th></tr></thead>
        <tbody>
          {#each signers as s (s.serial)}
            <tr>
              <td class="mono small">{s.serial.slice(0, 16)}…</td>
              <td class="small">{s.subject}</td>
              <td class="small">{stamp(s.not_after)}</td>
              <td>
                {#if s.revoked_at}<span class="badge err">revoked</span><div class="faint small">{s.revoke_reason}</div>
                {:else if s.not_after < Date.now()}<span class="badge">expired</span>
                {:else}<span class="badge ok">valid</span>{/if}
              </td>
              <td style="text-align:right">
                {#if !s.revoked_at && s.not_after > Date.now()}
                  <button class="btn sm" onclick={() => revoke('certs', s.serial, `signer certificate ${s.serial.slice(0, 8)}…`)}><Icon name="ban" size={13} /> Revoke</button>
                {/if}
              </td>
            </tr>
          {:else}
            <tr><td colspan="5" class="faint">No signer certificates yet: <span class="mono">ceci sign-cert --project {currentProject()?.name}</span></td></tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}

  {#if receipts}
    <h2>Receipts</h2>
    <div class="card flush">
      <table class="t">
        <thead><tr><th>#</th><th>Artifact</th><th>Digest</th><th>Signed</th><th>Status</th><th></th></tr></thead>
        <tbody>
          {#each receipts as a (a.id)}
            <tr>
              <td class="mono faint">{a.id}</td>
              <td><b>{a.name}</b> <span class="faint">{a.version}</span></td>
              <td class="mono small" title={a.digest}>{a.digest_alg}:{a.digest.slice(0, 12)}…</td>
              <td class="small">
                {a.signer} · {a.attested ? 'release attestation' : 'signer certificate'}
                {#if a.approved_by}<div class="faint">approved by {a.approved_by}</div>{/if}
                <div class="faint">{ago(a.created_at)}</div>
              </td>
              <td>{#if a.revoked_at}<span class="badge err">revoked</span><div class="faint small">{a.revoke_reason}</div>{:else}<span class="badge ok">valid</span>{/if}</td>
              <td style="text-align:right" class="nowrap">
                {#if a.attested}<button class="btn sm ghost" onclick={() => attestation(a)} title="Download the attestation"><Icon name="download" size={13} /></button>{/if}
                {#if !a.revoked_at}<button class="btn sm" onclick={() => revoke('artifacts', a.id, `receipt #${a.id}`)}><Icon name="ban" size={13} /> Revoke</button>{/if}
              </td>
            </tr>
          {:else}
            <tr><td colspan="6" class="faint">Nothing signed yet.</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}

  {#if !policy && !requests && !signers && !receipts}
    <div class="empty"><div class="big">You cannot see code signing in this project</div></div>
  {/if}
</div>

<style>
  h2 { margin: 0 0 8px; }
  label.row { gap: 6px; }
  .wrap { flex-wrap: wrap; }
</style>
