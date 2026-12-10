<script lang="ts">
  import { onMount } from 'svelte';
  import { api, enc, type Collection, type ConfigFile, type Project } from '../lib/api';
  import { link, navigate, query, setQuery } from '../lib/router.svelte';
  import { ask, can, loadProjects, projects, setProject, toast, toastError } from '../lib/state.svelte';
  import { ago } from '../lib/util';
  import Icon from '../lib/components/Icon.svelte';
  import ConnectApp from './ConnectApp.svelte';

  let project = $state<Project | null>(null);
  let configs = $state<ConfigFile[]>([]);
  let colls = $state<Collection[]>([]);
  let loaded = $state(false);
  let connecting = $state(query().has('connect'));
  const name = projects.current;
  const dismissKey = `ceci-guide-hidden:${name}`;
  let guideHidden = $state(localStorage.getItem(dismissKey) === '1');

  async function load() {
    try {
      [project, configs, colls] = await Promise.all([
        api.get<Project>(`/v1/projects/${enc(name)}`),
        api.get<ConfigFile[]>('/v1/configs'),
        api.get<Collection[]>('/v1/collections'),
      ]);
    } catch (e) {
      toastError(e);
    } finally {
      loaded = true;
    }
  }
  onMount(load);

  const steps = $derived([
    { done: true, title: 'Create the project', text: 'Done! It has its own environments, so nothing mixes with your other projects.' },
    {
      done: configs.length > 0,
      title: 'Add your settings',
      text: 'Paste a .env, JSON or YAML file. Secrets are encrypted, and every change is kept so you can undo it.',
      action: can('write') ? { label: 'Add a config file', icon: 'plus', fn: () => navigate('/configs?new=1') } : null,
    },
    {
      done: (project?.services.length ?? 0) > 0,
      title: 'Connect an app',
      text: 'Give your app its own key so it can fetch its settings. Copy-paste examples included.',
      action: can('admin') ? { label: 'Connect an app', icon: 'plug', fn: () => (connecting = true) } : null,
    },
  ]);
  const allDone = $derived(steps.every((s) => s.done));

  function hideGuide() {
    localStorage.setItem(dismissKey, '1');
    guideHidden = true;
  }

  async function editTitle() {
    if (!project) return;
    const t = await ask({ title: 'Rename project', message: `The short name “${project.name}” stays the same, so your apps keep working.`, confirm: 'Save', input: { label: 'Name', value: project.title, required: true } });
    if (t === null) return;
    try {
      project = await api.patch<Project>(`/v1/projects/${enc(name)}`, { title: t });
      await loadProjects();
    } catch (e) {
      toastError(e);
    }
  }

  async function editDescription() {
    if (!project) return;
    const d = await ask({ title: 'Describe this project', confirm: 'Save', input: { label: 'Description', value: project.description, placeholder: 'What is it, who uses it?' } });
    if (d === null) return;
    try {
      project = await api.patch<Project>(`/v1/projects/${enc(name)}`, { description: d });
    } catch (e) {
      toastError(e);
    }
  }

  async function remove() {
    if (!project) return;
    const prot = project.envs.some((e) => e.protected);
    const typed = await ask({
      title: `Delete ${project.title}?`,
      message: `This deletes its ${project.envs.length} environments, ${project.configs} config files and ${project.collections} collections. Apps connected to it lose access. Certificates are not affected.`,
      confirm: 'Delete project',
      danger: true,
      input: { label: `Type ${project.name} to confirm`, match: project.name, required: true },
    });
    if (typed === null) return;
    let reason = '';
    if (prot) {
      const r = await ask({ title: 'Reason', message: 'This project has protected environments. The reason goes into the audit log.', confirm: 'Delete', danger: true, input: { label: 'Reason', required: true } });
      if (r === null) return;
      reason = r;
    }
    try {
      await api.del(`/v1/projects/${enc(name)}?confirm=${enc(name)}&reason=${enc(reason)}`);
      await loadProjects();
      setProject(projects.list[0]?.name ?? '');
      toast(`Deleted ${project.title}`);
      navigate('/');
    } catch (e) {
      toastError(e);
    }
  }

  const byEnv = (env: string) => configs.filter((c) => c.env === env);
  const collsIn = (env: string) => colls.filter((c) => c.env === env);
</script>

<div class="page">
  {#if !loaded}
    <div class="faint">Loading…</div>
  {:else if project}
    <div class="page-head">
      <span class="pdot" style="background:{project.color || 'var(--accent)'}"></span>
      <h1>{project.title}</h1>
      {#if can('admin')}<button class="btn ghost icon sm" title="Rename" onclick={editTitle}><Icon name="edit" size={14} /></button>{/if}
      <code class="faint small">{project.name}</code>
      <div class="right row">
        {#if can('admin')}<button class="btn primary" onclick={() => (connecting = true)}><Icon name="plug" /> Connect an app</button>{/if}
      </div>
    </div>
    {#if project.description}
      <p class="desc">{project.description} {#if can('admin')}<button class="linkish small" onclick={editDescription}>edit</button>{/if}</p>
    {:else if can('admin')}
      <p class="desc"><button class="linkish faint" onclick={editDescription}>+ Add a short description</button></p>
    {/if}

    {#if !allDone && !guideHidden}
      <section class="card guide">
        <div class="row head">
          <Icon name="rocket" size={16} />
          <b class="grow">Getting started</b>
          <span class="faint small">{steps.filter((s) => s.done).length} of {steps.length} done</span>
          <button class="btn ghost icon sm" title="Hide" onclick={hideGuide}><Icon name="x" size={14} /></button>
        </div>
        <ol>
          {#each steps as s, i}
            <li class:done={s.done}>
              <span class="num">{#if s.done}<Icon name="check" size={13} />{:else}{i + 1}{/if}</span>
              <div class="grow">
                <b>{s.title}</b>
                <div class="faint small">{s.text}</div>
              </div>
              {#if !s.done && s.action}
                <button class="btn sm primary" onclick={s.action.fn}><Icon name={s.action.icon} size={13} /> {s.action.label}</button>
              {/if}
            </li>
          {/each}
        </ol>
      </section>
    {/if}

    <h3 class="section">Environments</h3>
    <div class="envs">
      {#each project.envs as e}
        {@const files = byEnv(e.name)}
        {@const cs = collsIn(e.name)}
        <section class="card env" style="--c:{e.color || 'var(--text-3)'}">
          <div class="row ehead">
            <span class="edot"></span>
            <b class="grow">{e.name}</b>
            {#if e.protected}<span class="badge" title="Changes need a reason"><Icon name="lock" size={11} /> protected</span>{/if}
          </div>
          {#if files.length}
            <ul class="files">
              {#each files as f}
                <li>
                  <a href="/configs/{enc(e.name)}/{enc(f.name)}" use:link><Icon name="file" size={13} /> <span class="mono">{f.name}</span></a>
                  <span class="faint small">v{f.head_version} · {ago(f.updated_at)}</span>
                </li>
              {/each}
            </ul>
          {:else}
            <p class="faint small empty-env">No config files yet.</p>
          {/if}
          <div class="row foot">
            {#if can('write')}<a class="small" href="/configs?new=1&env={enc(e.name)}" use:link><Icon name="plus" size={12} /> Add config</a>{/if}
            <a class="small right faint" href="/collections" use:link><Icon name="db" size={12} /> {cs.length} {cs.length === 1 ? 'collection' : 'collections'}</a>
          </div>
        </section>
      {/each}
    </div>

    <h3 class="section">Connected apps</h3>
    <section class="card apps">
      {#if project.services.length}
        <div class="row wrap">
          {#each project.services as s}
            <a class="app" href="/settings/services" use:link><Icon name="bot" size={14} /> {s}</a>
          {/each}
          {#if can('admin')}<button class="btn sm" onclick={() => (connecting = true)}><Icon name="plus" size={13} /> Another</button>{/if}
        </div>
      {:else}
        <div class="row">
          <span class="grow faint">No app can read this project yet.</span>
          {#if can('admin')}<button class="btn sm primary" onclick={() => (connecting = true)}><Icon name="plug" size={13} /> Connect an app</button>{/if}
        </div>
      {/if}
    </section>

    {#if can('admin') && projects.list.length > 1}
      <div class="danger">
        <button class="btn ghost sm danger-ghost" onclick={remove}><Icon name="trash" size={13} /> Delete this project</button>
      </div>
    {/if}
  {/if}
</div>

{#if connecting && project}
  <ConnectApp
    {project}
    {configs}
    onclose={() => {
      connecting = false;
      if (query().has('connect')) setQuery({ connect: null });
    }}
    ondone={load}
  />
{/if}

<style>
  .pdot { width: 14px; height: 14px; border-radius: 4px; flex: none; }
  .desc { margin: -6px 0 18px; color: var(--text-2); }
  .linkish { border: 0; background: none; padding: 0; color: var(--accent-2); cursor: pointer; font: inherit; }
  .card { background: var(--bg-2); border: 1px solid var(--line); border-radius: 12px; padding: 14px 16px; }
  .guide { margin-bottom: 22px; border-color: color-mix(in srgb, var(--accent) 40%, var(--line)); }
  .guide .head { gap: 8px; align-items: center; margin-bottom: 10px; }
  .guide .head :global(svg) { color: var(--accent-2); }
  ol { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 10px; }
  li { display: flex; align-items: center; gap: 12px; }
  .num {
    width: 24px; height: 24px; border-radius: 50%; flex: none; display: grid; place-items: center; font-size: 12px; font-weight: 700;
    border: 1px solid var(--line); color: var(--text-2);
  }
  li.done .num { background: var(--ok, #22c55e); border-color: transparent; color: white; }
  li.done b { color: var(--text-2); }
  .section { margin: 6px 0 10px; font-size: 12px; letter-spacing: 0.08em; text-transform: uppercase; color: var(--text-3); }
  .envs { display: grid; grid-template-columns: repeat(auto-fill, minmax(240px, 1fr)); gap: 12px; margin-bottom: 22px; }
  .env { display: flex; flex-direction: column; gap: 8px; border-top: 3px solid var(--c); }
  .ehead { gap: 8px; align-items: center; }
  .edot { width: 9px; height: 9px; border-radius: 50%; background: var(--c); }
  .files { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 4px; }
  .files li { display: flex; justify-content: space-between; gap: 8px; }
  .files a { display: inline-flex; align-items: center; gap: 6px; color: var(--text); }
  .empty-env { margin: 0; }
  .foot { margin-top: auto; padding-top: 6px; border-top: 1px solid var(--line); gap: 8px; }
  .foot a { display: inline-flex; align-items: center; gap: 4px; }
  .apps .row { gap: 8px; align-items: center; }
  .wrap { flex-wrap: wrap; }
  .app { display: inline-flex; align-items: center; gap: 6px; padding: 5px 10px; border: 1px solid var(--line); border-radius: 999px; color: var(--text); font-size: 13px; }
  .danger { margin-top: 28px; display: flex; justify-content: flex-end; }
  .danger-ghost { color: var(--text-3); }
  .danger-ghost:hover { color: var(--err, #ef4444); }
</style>
