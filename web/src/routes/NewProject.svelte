<script lang="ts">
  import { api, type Project } from '../lib/api';
  import { navigate } from '../lib/router.svelte';
  import { loadProjects, setProject, toast, toastError } from '../lib/state.svelte';
  import Icon from '../lib/components/Icon.svelte';
  import Modal from '../lib/components/Modal.svelte';

  let { onclose }: { onclose: () => void } = $props();

  const colors = ['#6366f1', '#10b981', '#f59e0b', '#ef4444', '#06b6d4', '#a855f7', '#ec4899', '#84cc16'];
  let title = $state('');
  let color = $state(colors[Math.floor(Math.random() * colors.length)]);
  let envs = $state([
    { name: 'dev', label: 'Development', hint: 'your laptop', on: true },
    { name: 'staging', label: 'Staging', hint: 'testing before release', on: true },
    { name: 'prod', label: 'Production', hint: 'the real thing — changes need a reason', on: true },
  ]);
  let extra = $state('');
  let busy = $state(false);

  // Same rule as the server: "My Shop API" → "my-shop-api".
  const slug = $derived(
    title.toLowerCase().trim().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48).replace(/-+$/, ''),
  );

  function addEnv(e: Event) {
    e.preventDefault();
    const n = extra.toLowerCase().trim().replace(/[^a-z0-9-]+/g, '-');
    if (n && !envs.some((x) => x.name === n)) envs.push({ name: n, label: n, hint: '', on: true });
    extra = '';
  }

  async function create(e: Event) {
    e.preventDefault();
    if (!slug) return;
    busy = true;
    try {
      const p = await api.post<Project>('/v1/projects', { title: title.trim(), color, envs: envs.filter((x) => x.on).map((x) => x.name) });
      await loadProjects();
      setProject(p.name);
      onclose();
      toast(`Project “${p.title}” is ready`);
      navigate(`/p/${encodeURIComponent(p.name)}/overview`);
    } catch (err) {
      toastError(err);
    } finally {
      busy = false;
    }
  }
</script>

<Modal title="New project" {onclose} width={540}>
  <form id="new-project" class="col" onsubmit={create}>
    <label class="field big">
      <span>What is it called?</span>
      <!-- svelte-ignore a11y_autofocus -->
      <input class="input" bind:value={title} placeholder="e.g. My Shop" autofocus required maxlength="80" />
      {#if slug}<span class="hint">Short name <code>{slug}</code> (used in links and by your apps)</span>{/if}
    </label>

    <div class="field">
      <span>Where will it run?</span>
      <div class="envs">
        {#each envs as e}
          <label class="env" class:on={e.on}>
            <input type="checkbox" bind:checked={e.on} />
            <span class="check"><Icon name="check" size={12} /></span>
            <span class="grow"><b>{e.label}</b>{#if e.hint}<span class="faint small">&nbsp;·&nbsp;{e.hint}</span>{/if}</span>
            <code class="faint small">{e.name}</code>
          </label>
        {/each}
      </div>
      <div class="row add">
        <input class="input sm" bind:value={extra} placeholder="Add another, e.g. qa" onkeydown={(e) => e.key === 'Enter' && addEnv(e)} />
        <button type="button" class="btn sm" onclick={addEnv} disabled={!extra.trim()}><Icon name="plus" size={13} /> Add</button>
      </div>
    </div>

    <div class="field">
      <span>Colour</span>
      <div class="row swatches">
        {#each colors as c}
          <button type="button" class="sw" class:on={c === color} style="background:{c}" onclick={() => (color = c)} aria-label="Colour {c}"></button>
        {/each}
      </div>
    </div>
  </form>
  {#snippet footer()}
    <button class="btn" onclick={onclose}>Cancel</button>
    <button class="btn primary" form="new-project" disabled={busy || !slug || !envs.some((e) => e.on)}>
      <Icon name="rocket" size={14} /> Create project
    </button>
  {/snippet}
</Modal>

<style>
  .col { display: flex; flex-direction: column; gap: 18px; }
  .field { display: flex; flex-direction: column; gap: 6px; font-size: 13px; color: var(--text-2); }
  .field > span:first-child { font-weight: 600; color: var(--text); }
  .field.big input { height: 42px; font-size: 16px; }
  .envs { display: flex; flex-direction: column; gap: 6px; }
  .env {
    display: flex; align-items: center; gap: 10px; padding: 9px 11px; border: 1px solid var(--line); border-radius: 9px;
    cursor: pointer; color: var(--text-2);
  }
  .env.on { border-color: color-mix(in srgb, var(--accent) 55%, var(--line)); background: color-mix(in srgb, var(--accent) 7%, transparent); color: var(--text); }
  .env input { position: absolute; opacity: 0; pointer-events: none; }
  .check { width: 18px; height: 18px; border-radius: 5px; border: 1px solid var(--line); display: grid; place-items: center; color: transparent; flex: none; }
  .env.on .check { background: var(--accent); border-color: var(--accent); color: white; }
  .add { gap: 6px; margin-top: 4px; }
  .add .input { flex: 1; }
  .swatches { gap: 8px; }
  .sw { width: 24px; height: 24px; border-radius: 7px; border: 2px solid transparent; cursor: pointer; }
  .sw.on { outline: 2px solid var(--text); outline-offset: 2px; }
</style>
