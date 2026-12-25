<script lang="ts">
  import { onMount } from 'svelte';
  import { api, enc } from '../lib/api';
  import { toast, toastError } from '../lib/state.svelte';
  import { ago, bytes, download } from '../lib/util';
  import Icon from '../lib/components/Icon.svelte';
  import Modal from '../lib/components/Modal.svelte';

  type BackupStatus = { schedule: string; dir: string; keep: number; next_at?: number; last_at?: number; last_ok: boolean; last_file?: string; last_bytes?: number; last_error?: string; duration_ms?: number; stale: boolean };
  type BackupFile = { name: string; bytes: number; created_at: number };

  let status = $state<BackupStatus | null>(null);
  let files = $state<BackupFile[]>([]);
  let busy = $state(false);

  async function load() {
    try {
      const r = await api.get<{ status: BackupStatus; files: BackupFile[] }>('/v1/backups');
      status = r.status;
      files = r.files;
    } catch (e) {
      toastError(e);
    }
  }
  onMount(load);

  async function runNow() {
    busy = true;
    try {
      const f = await api.post<BackupFile>('/v1/backups', {});
      toast(`Backup ${f.name} written (${bytes(f.bytes)})`);
    } catch (e) {
      toastError(e);
    } finally {
      busy = false;
      load();
    }
  }

  // ---- download, encrypted with a password chosen here ----
  let picked = $state<BackupFile | null>(null);
  let pw = $state('');
  let repeat = $state('');
  let fetching = $state(false);

  function pick(f: BackupFile) {
    picked = f;
    pw = repeat = '';
  }
  function close() {
    if (fetching) return;
    picked = null;
    pw = repeat = '';
  }

  async function getFile(e: Event) {
    e.preventDefault();
    if (!picked || pw !== repeat) return;
    fetching = true;
    let ok = false;
    try {
      const blob = await api.post<Blob>(`/v1/backups/${enc(picked.name)}/download`, { password: pw }, { blob: true });
      download(`${picked.name}.age`, blob, 'application/octet-stream');
      toast(`Downloaded ${picked.name}.age`);
      ok = true;
    } catch (err) {
      toastError(err);
    } finally {
      fetching = false;
      if (ok) close();
    }
  }
</script>

{#if status}
  <div class="grid cols-3" style="align-items:start">
    <div class="card">
      <h3>Schedule</h3>
      {#if status.schedule}
        <p><code>{status.schedule}</code></p>
        <p class="faint small">Next: {status.next_at ? new Date(status.next_at).toLocaleString() : '—'}. Keeps the newest {status.keep || 'all'}.</p>
      {:else}
        <p class="badge warn">not scheduled</p>
        <p class="faint small">Set <code>backup.schedule</code> in <code>ceci.yaml</code>, e.g. <code>"0 3 * * *"</code> for 03:00 every day.</p>
      {/if}
    </div>
    <div class="card">
      <h3>Last backup</h3>
      {#if !status.last_at}
        <p class="faint">None yet.</p>
      {:else if status.last_ok}
        <p><span class="badge ok">ok</span> {ago(status.last_at)}{status.last_bytes ? ` · ${bytes(status.last_bytes)}` : ''}</p>
      {:else}
        <p><span class="badge err">failed</span> {ago(status.last_at)}</p>
        <p class="small mono">{status.last_error}</p>
      {/if}
      {#if status.stale}<p class="badge err">No backup for longer than the schedule allows</p>{/if}
      <button class="btn primary" onclick={runNow} disabled={busy}><Icon name="plus" /> {busy ? 'Backing up…' : 'Back up now'}</button>
    </div>
    <div class="card">
      <h3>Where</h3>
      <p class="mono small">{status.dir}</p>
      <p class="faint small">
        A folder on another disk, or one that is synced off this machine, survives a failed disk. Backups are encrypted with the master key:
        <b>keep a copy of <code>master.key</code> somewhere else too</b>, or the backups cannot be read.
      </p>
    </div>
  </div>
  <div class="card flush" style="margin-top:14px">
    <table class="t">
      <thead><tr><th>Backup</th><th>Size</th><th>Made</th><th></th></tr></thead>
      <tbody>
        {#each files as f (f.name)}
          <tr><td class="mono">{f.name}</td><td>{bytes(f.bytes)}</td><td class="faint" title={new Date(f.created_at).toLocaleString()}>{ago(f.created_at)}</td>
            <td style="text-align:right"><button class="btn sm" onclick={() => pick(f)} aria-label="Download {f.name}"><Icon name="download" size={13} /> Download</button></td></tr>
        {:else}
          <tr><td colspan="4" class="faint">No backups in this folder yet.</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
  <p class="faint small">To restore: stop CECI, then run <code>ceci restore {status.dir}/&lt;file&gt;</code>. The current database is kept as a copy first.
    A downloaded file (<code>.db.age</code>) is restored the same way, and the command asks for its password.</p>
{/if}

{#if picked}
  <Modal title="Download backup" onclose={close} width={460}>
    <form id="bkdl" class="form-grid" onsubmit={getFile}>
      <p class="muted full" style="margin:0">Choose a password for <span class="mono">{picked.name}</span>. The file you get only opens with it.</p>
      <label class="field full">Password <input class="input" type="password" bind:value={pw} autocomplete="new-password" minlength="10" required /></label>
      <label class="field full">Repeat <input class="input" type="password" bind:value={repeat} autocomplete="new-password" required /></label>
      {#if repeat && pw !== repeat}<p class="small full" style="margin:0;color:var(--err)">The passwords do not match.</p>{/if}
      <p class="faint small full" style="margin:0">CECI does not keep this password: if you lose it, this file cannot be opened. To restore you also need <code>master.key</code>, which is not in the file.</p>
    </form>
    {#snippet footer()}
      <button class="btn" onclick={close} disabled={fetching}>Cancel</button>
      <button class="btn primary" form="bkdl" disabled={fetching || pw.length < 10 || pw !== repeat}><Icon name="download" /> {fetching ? 'Encrypting…' : 'Download'}</button>
    {/snippet}
  </Modal>
{/if}
