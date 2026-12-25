<script lang="ts">
  import { onMount } from 'svelte';
  import { api, enc } from '../lib/api';
  import { ask, featureOn, toast, toastError } from '../lib/state.svelte';
  import { ago, bytes, copy, download } from '../lib/util';
  import Icon from '../lib/components/Icon.svelte';
  import Modal from '../lib/components/Modal.svelte';

  type BackupStatus = { schedule: string; dir: string; keep: number; next_at?: number; last_at?: number; last_ok: boolean; last_file?: string; last_bytes?: number; last_error?: string; duration_ms?: number; stale: boolean; password?: { id: string; since: number } };
  type BackupFile = { name: string; bytes: number; created_at: number; protected: boolean };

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

  async function pick(f: BackupFile) {
    if (f.protected) {
      try {
        download(f.name, await api.post<Blob>(`/v1/backups/${enc(f.name)}/download`, {}, { blob: true }), 'application/octet-stream');
        toast(`Downloaded ${f.name}. It opens with your backup password.`);
      } catch (e) {
        toastError(e);
      }
      return;
    }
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

  // ---- password for the backups in the folder ----
  let made = $state<{ password: string; id: string } | null>(null);
  let typed = $state('');
  let saving = $state(false);

  async function newPassword() {
    try {
      made = await api.post<{ password: string; id: string }>('/v1/backups/password');
      typed = '';
    } catch (e) {
      toastError(e);
    }
  }
  function closePassword() {
    made = null;
    typed = '';
  }
  async function usePassword(e: Event) {
    e.preventDefault();
    if (!made || typed.trim() !== made.password) return;
    saving = true;
    try {
      await api.put('/v1/backups/password', { password: made.password });
      toast('New backups now have a password');
      closePassword();
      load();
    } catch (err) {
      toastError(err);
    } finally {
      saving = false;
    }
  }
  async function removePassword() {
    const ok = await ask({
      title: 'Stop using a password?',
      message: 'New backups are made without one. The ones made until now still need the password.',
      confirm: 'Stop using it', danger: true,
    });
    if (ok === null) return;
    try {
      await api.del('/v1/backups/password');
      load();
    } catch (e) {
      toastError(e);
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
  <div class="card" style="margin-top:14px">
    <div class="row">
      <div class="grow">
        <h3>Password {#if status.password}<span class="badge ok">on</span>{:else}<span class="badge">off</span>{/if}</h3>
        {#if status.password}
          <p class="faint small" style="margin:0">Backups made since {new Date(status.password.since).toLocaleString()} open only with the password <code>{status.password.id}</code>. CECI cannot show it again.</p>
        {:else}
          <p class="faint small" style="margin:0">Optional. New backups, scheduled ones too, then open only with a password that you keep and CECI does not.</p>
        {/if}
      </div>
      <button class="btn" onclick={newPassword}><Icon name="key" /> {status.password ? 'New password' : 'Set a password'}</button>
      {#if status.password}<button class="btn" onclick={removePassword}>Stop using it</button>{/if}
    </div>
  </div>
  <div class="card flush" style="margin-top:14px">
    <table class="t">
      <thead><tr><th>Backup</th><th>Size</th><th>Made</th><th></th></tr></thead>
      <tbody>
        {#each files as f (f.name)}
          <tr><td class="mono">{f.name}{#if f.protected}&nbsp; <span class="badge ok">password</span>{/if}</td><td>{bytes(f.bytes)}</td><td class="faint" title={new Date(f.created_at).toLocaleString()}>{ago(f.created_at)}</td>
            <td style="text-align:right">{#if featureOn('backup_downloads')}<button class="btn sm" onclick={() => pick(f)} aria-label="Download {f.name}"><Icon name="download" size={13} /> Download</button>{/if}</td></tr>
        {:else}
          <tr><td colspan="4" class="faint">No backups in this folder yet.</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
  <p class="faint small">To restore: stop CECI, then run <code>ceci restore {status.dir}/&lt;file&gt;</code>. The current database is kept as a copy first.
    For a file with a password (<code>.db.age</code>) the command asks for it.</p>
{/if}

{#if made}
  <Modal title="Backup password" onclose={closePassword} width={560}>
    <form id="bkpw" class="form-grid" onsubmit={usePassword}>
      <p class="muted full" style="margin:0">Save this in your password manager (Bitwarden, 1Password, …) now. CECI does not keep it and shows it only once.</p>
      <div class="field full">
        <span>Password <code>{made.id}</code></span>
        <div class="row">
          <pre class="code-block grow" style="margin:0;white-space:pre-wrap;word-break:break-all">{made.password}</pre>
          <button type="button" class="btn icon" title="Copy" onclick={async () => toast((await copy(made!.password)) ? 'Password copied' : 'Copy failed', 'info')}><Icon name="copy" /></button>
        </div>
      </div>
      <!-- A name and a password field, so that a password manager offers to save them. -->
      <label class="field full">Name for your password manager <input class="input" name="username" autocomplete="username" readonly value="ceci-backup-{made.id}" /></label>
      <label class="field full">Paste it back from there <input class="input" type="password" name="password" autocomplete="new-password" bind:value={typed} required /></label>
      {#if typed && typed.trim() !== made.password}<p class="small full" style="margin:0;color:var(--err)">This is not the password above.</p>{/if}
      <p class="faint small full" style="margin:0"><b>If you lose it, nobody can open these backups.</b> Backups already in the folder do not change{status?.password ? ' and still need the password they were made with' : ' and have no password'}. To restore you also need <code>master.key</code>.</p>
    </form>
    {#snippet footer()}
      <button class="btn" onclick={closePassword} disabled={saving}>Cancel</button>
      <button class="btn primary" form="bkpw" disabled={saving || typed.trim() !== made?.password}>Use this password</button>
    {/snippet}
  </Modal>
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
