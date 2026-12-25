<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { api, ApiError, enc, type ConfigFile, type ConfigVersion, scoped } from '../lib/api';
  import { createEditor, createMerge, type EditorHandle } from '../lib/cm';
  import { link, navigate, query } from '../lib/router.svelte';
  import { ask, can, envByName, loadEnvs, reasonFor, toast, toastError, ui } from '../lib/state.svelte';
  import { ago, bytes, copy, download, formats, keyLabel, shortcut, stamp } from '../lib/util';
  import Icon from '../lib/components/Icon.svelte';
  import Switch from '../lib/components/Switch.svelte';
  import EnvTag from '../lib/components/EnvTag.svelte';

  let { env, name }: { env: string; name: string } = $props();

  const templates: Record<string, string> = {
    dotenv: '# KEY=value\nLOG_LEVEL=info\n',
    json: '{\n  "logLevel": "info"\n}\n',
    yaml: 'log_level: info\n',
    toml: 'log_level = "info"\n',
    text: '',
  };

  let cfg = $state<ConfigFile | null>(null);
  let saved = $state(''); // content of head version
  let draft = $state('');
  let format = $state('dotenv');
  let versions = $state<ConfigVersion[]>([]);
  let loading = $state(true);
  let saving = $state(false);
  let message = $state('');
  let diffVersion = $state<number | null>(null);
  let newSecret = $state('');
  let preview = $state<string | null>(null); // rendered head version, when shown
  let editorEl: HTMLDivElement | undefined = $state();
  let mergeEl: HTMLDivElement | undefined = $state();
  let previewEl: HTMLDivElement | undefined = $state();
  let editor: EditorHandle | null = null;

  const isNew = $derived(!cfg);
  const dirty = $derived(draft !== saved || (cfg !== null && format !== cfg.format));
  const writable = $derived(can('write'));
  const base = $derived(`/v1/envs/${enc(env)}/configs/${enc(name)}`);

  $effect(() => {
    ui.activeEnv = env;
    return () => (ui.activeEnv = '');
  });

  async function load() {
    loading = true;
    try {
      const r = await api.get<{ config: ConfigFile; content: string }>(`${base}?meta=1`);
      cfg = r.config;
      saved = draft = r.content;
      format = r.config.format;
      versions = await api.get<ConfigVersion[]>(`${base}/versions`);
    } catch (e) {
      if (e instanceof ApiError && e.status === 404 && query().get('new') === '1') {
        cfg = null;
        format = query().get('format') || 'dotenv';
        saved = '';
        draft = templates[format] ?? '';
      } else {
        toastError(e);
        navigate('/configs', true);
        return;
      }
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    load();
    const before = (e: BeforeUnloadEvent) => {
      if (dirty) e.preventDefault();
    };
    window.addEventListener('beforeunload', before);
    return () => {
      window.removeEventListener('beforeunload', before);
      editor?.destroy();
    };
  });

  // (Re)create the editor when the language or theme changes.
  $effect(() => {
    if (loading || !editorEl || diffVersion !== null || preview !== null) return;
    const el = editorEl;
    const fmt = format;
    const dark = ui.theme === 'dark';
    let cancelled = false;
    const doc = untrack(() => draft);
    createEditor(el, { doc, format: fmt, dark, readOnly: !writable, onChange: (s) => (draft = s) }).then((h) => {
      if (cancelled) h.destroy();
      else editor = h;
    });
    return () => {
      cancelled = true;
      editor?.destroy();
      editor = null;
    };
  });

  // Merge view for comparing a past version with the current draft.
  $effect(() => {
    if (diffVersion === null || !mergeEl) return;
    const el = mergeEl;
    const v = diffVersion;
    let handle: { destroy: () => void } | null = null;
    let cancelled = false;
    api.get<{ content: string }>(`${base}?meta=1&version=${v}`).then(async (r) => {
      if (cancelled) return;
      handle = await createMerge(el, { a: r.content, b: untrack(() => draft), format: untrack(() => format), dark: ui.theme === 'dark' });
      if (cancelled) handle.destroy();
    }, toastError);
    return () => {
      cancelled = true;
      handle?.destroy();
    };
  });

  // Read-only view of the rendered head version (${kv:…} references expanded).
  $effect(() => {
    if (preview === null || !previewEl) return;
    const el = previewEl;
    const doc = preview;
    let handle: EditorHandle | null = null;
    let cancelled = false;
    createEditor(el, { doc, format: untrack(() => format), dark: ui.theme === 'dark', readOnly: true }).then((h) => {
      if (cancelled) h.destroy();
      else handle = h;
    });
    return () => {
      cancelled = true;
      handle?.destroy();
    };
  });

  async function showPreview() {
    try {
      const r = await api.get<{ rendered?: string }>(`${base}?meta=1&render=1`);
      diffVersion = null;
      preview = r.rendered ?? '';
    } catch (e) {
      toastError(e);
    }
  }

  async function setInterpolate(on: boolean) {
    const reason = await reasonFor(env, on ? 'Turn on KV references' : 'Turn off KV references');
    if (reason === null) return;
    try {
      const r = await api.put<{ config: ConfigFile; pending_approval?: boolean; message?: string }>(base, { interpolate: on, reason });
      if (r.pending_approval) return toast(r.message ?? 'Sent for approval', 'info', { label: 'Approvals', fn: () => navigate('/approvals') });
      cfg = r.config;
      if (!on) preview = null;
      toast(on ? 'KV references are rendered when this file is read' : 'KV references are left as text');
    } catch (e) {
      toastError(e);
    }
  }

  async function save() {
    if (!writable || saving) return;
    if (!dirty && !isNew) return toast('No changes to save', 'info');
    const reason = await reasonFor(env, isNew ? 'Create' : 'Save');
    if (reason === null) return;
    saving = true;
    try {
      const r = await api.put<{ config: ConfigFile; unchanged: boolean; pending_approval?: boolean; message?: string }>(base, {
        content: draft, format, message, reason, base_version: cfg?.head_version ?? 0,
      });
      if (r.pending_approval) {
        toast(r.message ?? 'Sent for approval', 'info', { label: 'Approvals', fn: () => navigate('/approvals') });
        return;
      }
      const created = isNew;
      cfg = r.config;
      saved = draft;
      message = '';
      versions = await api.get<ConfigVersion[]>(`${base}/versions`);
      toast(r.unchanged ? 'No changes' : created ? `Created ${name} in ${env}` : `Saved version ${r.config.head_version}`);
      if (created) {
        navigate(`/configs/${env}/${enc(name)}`, true);
        loadEnvs();
      }
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        toast(e.message, 'err', { label: 'Reload', fn: load });
      } else toastError(e);
    } finally {
      saving = false;
    }
  }

  async function restore(v: number) {
    const reason = envByName(env)?.protected
      ? await reasonFor(env, `Restore v${v}`)
      : await ask({ title: `Restore version ${v}?`, message: 'This creates a new version with the old content. Nothing is lost.', confirm: 'Restore' });
    if (reason === null) return;
    try {
      const r = await api.post<{ pending_approval?: boolean; message?: string }>(`${base}/rollback`, { version: v, reason });
      if (r?.pending_approval) return toast(r.message ?? 'Sent for approval', 'info');
      diffVersion = null;
      await load();
      toast(`Restored v${v} as a new version`);
    } catch (e) {
      toastError(e);
    }
  }

  async function remove() {
    const env_ = envByName(env);
    const ok = await ask({
      title: `Delete ${name} from ${env}?`,
      message: 'All versions are deleted. This cannot be undone.' + (env_?.protected ? ' Give a reason (protected environment).' : ' Type the file name to confirm.'),
      confirm: 'Delete', danger: true,
      input: env_?.protected ? { label: 'Reason', required: true } : { label: 'File name', match: name },
    });
    if (ok === null) return;
    try {
      const r = await api.del<{ pending_approval?: boolean; message?: string }>(`${base}?reason=${enc(env_?.protected ? ok : '')}`);
      if (r?.pending_approval) return toast(r.message ?? 'Sent for approval', 'info');
      toast(`Deleted ${name} from ${env}`);
      loadEnvs();
      navigate('/configs');
    } catch (e) {
      toastError(e);
    }
  }

  async function exportAs(fmt: string) {
    try {
      const body = await api.get<string>(`${base}?format=${fmt}`, { raw: true });
      const ext = fmt === 'raw' ? '' : fmt === 'export' ? '.sh' : fmt === 'dotenv' ? '.env' : '.' + fmt;
      download(`${env}-${name}${ext}`, body);
    } catch (e) {
      toastError(e);
    }
  }

  async function saveSecrets(keys: string[]) {
    const reason = await reasonFor(env, 'Update secret keys');
    if (reason === null) return;
    try {
      const r = await api.put<{ config: ConfigFile }>(base, { secret_keys: keys, reason });
      cfg = r.config;
      newSecret = '';
    } catch (e) {
      toastError(e);
    }
  }

  const curl = $derived(
    `curl -H "Authorization: Bearer $CECI_TOKEN" \\\n  ${location.origin}${scoped(base)}?format=dotenv`,
  );
</script>

<svelte:window onkeydown={(e) => { if (shortcut(e, 's')) { e.preventDefault(); save(); } }} />

<div class="page wide">
  <div class="page-head">
    <a class="btn ghost icon" href="/configs" use:link aria-label="Back"><Icon name="back" size={16} /></a>
    <EnvTag name={env} />
    <h1 class="mono">{name}</h1>
    {#if cfg}<span class="badge accent">v{cfg.head_version}</span>{:else if !loading}<span class="badge warn">new</span>{/if}
    {#if dirty && !loading}<span class="badge warn">unsaved</span>{/if}
    <div class="right row">
      <select class="input" bind:value={format} disabled={!writable} title="Format">
        {#each formats as f}<option>{f}</option>{/each}
      </select>
      {#if cfg}
        <a class="btn" href="/compare?name={enc(name)}" use:link><Icon name="columns" /> Compare</a>
        <select class="input" onchange={(e) => { exportAs(e.currentTarget.value); e.currentTarget.value = ''; }} title="Download">
          <option value="">Download…</option>
          <option value="raw">original</option>
          <option value="json">as JSON</option>
          <option value="yaml">as YAML</option>
          <option value="dotenv">as .env</option>
          <option value="export">as shell exports</option>
        </select>
      {/if}
    </div>
  </div>

  <div class="layout">
    <div class="editor-col">
      {#if preview !== null}
        <div class="diff-head row">
          <span class="badge accent">rendered v{cfg?.head_version}</span>
          <span class="faint small">{dirty ? 'Saved version, not your draft. ' : ''}Read-only: values come from KV in {env}.</span>
          <span class="grow"></span>
          <button class="btn sm" onclick={showPreview}><Icon name="refresh" size={14} /> Refresh</button>
          <button class="btn sm" onclick={() => (preview = null)}>Back to editor</button>
        </div>
        <div class="editor" bind:this={previewEl}></div>
      {:else if diffVersion !== null}
        <div class="diff-head row">
          <span class="badge">v{diffVersion}</span> <Icon name="chevron" size={14} /> <span class="badge accent">current {dirty ? 'draft' : `v${cfg?.head_version}`}</span>
          <span class="grow"></span>
          {#if writable && diffVersion !== cfg?.head_version}<button class="btn sm" onclick={() => restore(diffVersion!)}><Icon name="history" size={14} /> Restore v{diffVersion}</button>{/if}
          <button class="btn sm" onclick={() => (diffVersion = null)}>Back to editor</button>
        </div>
        <div class="editor merge" bind:this={mergeEl}></div>
      {:else}
        <div class="editor" bind:this={editorEl}>
          {#if loading}<div class="faint" style="padding:14px">Loading…</div>{/if}
        </div>
      {/if}
      {#if writable && diffVersion === null && preview === null}
        <div class="savebar">
          <input class="input grow" placeholder="Describe the change (optional)" aria-label="Describe the change" bind:value={message}
            onkeydown={(e) => e.key === 'Enter' && save()} />
          <span class="faint small nowrap"><kbd>{keyLabel('S')}</kbd></span>
          <button class="btn primary" onclick={save} disabled={saving || (!dirty && !isNew)}>
            {saving ? 'Saving…' : isNew ? 'Create' : 'Save'}
          </button>
        </div>
      {/if}
    </div>

    <aside class="side-col">
      {#if cfg}
        <section class="card">
          <h3>History</h3>
          <div class="versions">
            {#each versions as v (v.version)}
              <div class="ver" class:on={diffVersion === v.version}>
                <div class="row">
                  <span class="badge {v.version === cfg.head_version ? 'accent' : ''}">v{v.version}</span>
                  <span class="small grow ellipsis">{v.author}</span>
                  <span class="faint small nowrap" title={stamp(v.created_at)}>{ago(v.created_at)}</span>
                </div>
                {#if v.message}<div class="small muted msg">{v.message}</div>{/if}
                <div class="row" style="margin-top:4px">
                  <span class="faint small mono">{v.sha256.slice(0, 8)} · {bytes(v.size)}</span>
                  <button class="btn ghost sm right" onclick={() => { preview = null; diffVersion = v.version; }}>Diff</button>
                </div>
              </div>
            {/each}
          </div>
        </section>

        <section class="card">
          <h3>KV references</h3>
          <label class="row small">
            <Switch size="sm" label="Render KV references when read" checked={cfg.interpolate} disabled={!writable} onchange={setInterpolate} />
            <span>Render <code>{'${kv:collection/key}'}</code> when read</span>
          </label>
          <p class="faint small" style="margin:8px 0">
            Values come from KV in {env}, read with the reader's own permissions; any refusal fails the whole read.
            Write <code>%7D</code> for <code>{'}'}</code> in a key, and <code>{'$${'}</code> for a literal <code>{'${'}</code>.
            Versions and diffs stay on the template.
          </p>
          {#if cfg.interpolate}
            <button class="btn sm" onclick={showPreview}><Icon name="eye" size={14} /> Preview rendered</button>
          {/if}
        </section>

        <section class="card">
          <h3>Masked keys</h3>
          <p class="faint small" style="margin:0 0 8px">
            Keys that look secret (<code>*_KEY</code>, <code>*TOKEN*</code>, <code>*PASSWORD*</code>, URLs with passwords…) are masked
            in comparisons automatically. Add more here.
          </p>
          <div class="row wrap" style="margin-bottom:8px">
            {#each cfg.secret_keys as k}
              <span class="badge">{k}
                {#if writable}<button class="x" onclick={() => saveSecrets(cfg!.secret_keys.filter((x) => x !== k))} aria-label="remove">×</button>{/if}
              </span>
            {:else}<span class="faint small">No extra keys</span>{/each}
          </div>
          {#if writable}
            <form class="row" onsubmit={(e) => { e.preventDefault(); if (newSecret.trim()) saveSecrets([...cfg!.secret_keys, newSecret.trim()]); }}>
              <input class="input grow mono" bind:value={newSecret} placeholder="KEY_NAME" />
              <button class="btn sm">Add</button>
            </form>
          {/if}
        </section>

        <section class="card">
          <h3>Use from a service</h3>
          <pre class="code-block">{curl}</pre>
          <div class="row" style="margin-top:8px">
            <button class="btn sm" onclick={async () => toast((await copy(curl)) ? 'Copied' : 'Copy failed', 'info')}><Icon name="copy" size={13} /> Copy</button>
            <a class="small right" href="/settings/access" use:link>Create a token →</a>
          </div>
        </section>

        {#if writable}
          <button class="btn danger" onclick={remove}><Icon name="trash" /> Delete from {env}</button>
        {/if}
      {:else if !loading}
        <section class="card">
          <h3>New file</h3>
          <p class="muted small" style="margin:0">
            Write the content and press <b>Create</b>. Every save becomes a version you can diff and restore.
          </p>
        </section>
      {/if}
    </aside>
  </div>
</div>

<style>
  .wide { max-width: 1600px; }
  .layout { display: grid; grid-template-columns: minmax(0, 1fr) 320px; gap: 16px; align-items: start; }
  .editor-col { display: flex; flex-direction: column; gap: 10px; min-width: 0; }
  .editor { height: calc(100vh - 230px); min-height: 360px; border: 1px solid var(--line); border-radius: 10px; overflow: hidden; background: var(--bg-2); }
  .editor.merge { overflow: auto; }
  .editor :global(.cm-editor) { height: 100%; }
  .editor.merge :global(.cm-mergeView) { height: 100%; }
  .savebar { display: flex; gap: 8px; align-items: center; }
  .diff-head { padding: 0 2px; }
  .side-col { display: flex; flex-direction: column; gap: 12px; position: sticky; top: 12px; }
  .versions { display: flex; flex-direction: column; gap: 4px; max-height: 340px; overflow: auto; margin: 0 -6px; }
  .ver { padding: 8px; border-radius: 8px; }
  .ver:hover, .ver.on { background: var(--bg-hover); }
  .msg { margin-top: 3px; }
  .x { border: 0; background: none; cursor: pointer; color: var(--text-3); padding: 0 0 0 4px; }
  @media (max-width: 1100px) { .layout { grid-template-columns: 1fr; } .side-col { position: static; } }
</style>
