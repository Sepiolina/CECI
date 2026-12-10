<script lang="ts">
  import { can, currentProject, projects, setProject, ui } from '../state.svelte';
  import { navigate, route } from '../router.svelte';
  import Icon from './Icon.svelte';

  let open = $state(false);
  let root: HTMLDivElement;

  const cur = $derived(currentProject());

  function pick(name: string) {
    open = false;
    setProject(name);
    // Stay on the same kind of page when switching (configs → configs).
    const page = route.project ? route.path.split('/').slice(0, 2).join('/') : '/overview';
    navigate(`/p/${encodeURIComponent(name)}${page === '/' ? '/overview' : page}`);
  }

  function onwin(e: MouseEvent) {
    if (open && root && !root.contains(e.target as Node)) open = false;
  }
  function onkey(e: KeyboardEvent) {
    if (open && e.key === 'Escape') open = false;
  }
</script>

<svelte:window onclick={onwin} onkeydown={onkey} />

<div class="sw" bind:this={root}>
  <button class="cur" onclick={() => (open = !open)} aria-haspopup="listbox" aria-expanded={open} title="Switch project">
    <span class="dot" style="background:{cur?.color || 'var(--accent)'}"></span>
    <span class="grow ellipsis">{cur?.title ?? 'No project'}</span>
    <Icon name="down" size={14} />
  </button>
  {#if open}
    <div class="menu" role="listbox">
      {#each projects.list as p}
        <button class="item" class:on={p.name === projects.current} role="option" aria-selected={p.name === projects.current} onclick={() => pick(p.name)}>
          <span class="dot" style="background:{p.color || 'var(--accent)'}"></span>
          <span class="grow ellipsis">{p.title}</span>
          {#if p.name === projects.current}<Icon name="check" size={14} />{/if}
        </button>
      {/each}
      {#if can('admin')}
        <button class="item new" onclick={() => { open = false; ui.newProjectOpen = true; }}>
          <Icon name="plus" size={14} /> <span class="grow">New project</span>
        </button>
      {/if}
    </div>
  {/if}
</div>

<style>
  .sw { position: relative; margin: 2px 0 4px; }
  .cur {
    width: 100%; display: flex; align-items: center; gap: 9px; height: 36px; padding: 0 10px;
    border: 1px solid var(--line); border-radius: 8px; background: var(--bg); color: var(--text);
    font: inherit; font-size: 13.5px; font-weight: 600; cursor: pointer; text-align: left;
  }
  .cur:hover { border-color: var(--line-2, var(--text-3)); }
  .dot { width: 9px; height: 9px; border-radius: 3px; flex: none; }
  .menu {
    position: absolute; left: 0; right: 0; top: calc(100% + 4px); z-index: 40; padding: 4px;
    background: var(--bg-2); border: 1px solid var(--line); border-radius: 10px; box-shadow: var(--shadow);
    max-height: 60vh; overflow: auto;
  }
  .item {
    width: 100%; display: flex; align-items: center; gap: 9px; padding: 8px 9px; border: 0; border-radius: 7px;
    background: none; color: var(--text-2); font: inherit; font-size: 13.5px; cursor: pointer; text-align: left;
  }
  .item:hover, .item.on { background: var(--bg-hover); color: var(--text); }
  .item.new { color: var(--accent-2); border-top: 1px solid var(--line); border-radius: 0 0 7px 7px; margin-top: 4px; }
</style>
