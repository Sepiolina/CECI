<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon from './Icon.svelte';

  let {
    title,
    onclose,
    width = 520,
    children,
    footer,
  }: { title: string; onclose: () => void; width?: number; children: Snippet; footer?: Snippet } = $props();

  function onkey(e: KeyboardEvent) {
    if (e.key === 'Escape') onclose();
  }
</script>

<svelte:window onkeydown={onkey} />

<!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
<div class="backdrop" onclick={(e) => e.target === e.currentTarget && onclose()}>
  <div class="modal" style="width:min({width}px, 94vw)" role="dialog" aria-modal="true" aria-label={title}>
    <div class="head">
      <h2>{title}</h2>
      <button class="btn ghost icon sm right" onclick={onclose} aria-label="Close"><Icon name="x" /></button>
    </div>
    <div class="body">{@render children()}</div>
    {#if footer}<div class="foot">{@render footer()}</div>{/if}
  </div>
</div>

<style>
  .backdrop {
    position: fixed; inset: 0; background: rgba(5, 7, 12, 0.55); backdrop-filter: blur(2px);
    display: flex; align-items: flex-start; justify-content: center; padding-top: 10vh; z-index: 50;
    animation: fade-in 0.12s ease-out;
  }
  .modal {
    background: var(--bg-2); border: 1px solid var(--line); border-radius: 14px; box-shadow: var(--shadow);
    max-height: 80vh; display: flex; flex-direction: column;
  }
  .head { display: flex; align-items: center; padding: 14px 16px 0; }
  .head h2 { margin: 0; }
  .body { padding: 14px 16px; overflow: auto; }
  .foot { padding: 12px 16px; border-top: 1px solid var(--line); display: flex; justify-content: flex-end; gap: 8px; }
</style>
