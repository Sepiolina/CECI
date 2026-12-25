<script module lang="ts">
  const stack: string[] = []; // open dialogs, the top one last
</script>

<script lang="ts">
  import { onMount, type Snippet } from 'svelte';
  import Icon from './Icon.svelte';

  let {
    title,
    onclose,
    width = 520,
    children,
    footer,
  }: { title: string; onclose: () => void; width?: number; children: Snippet; footer?: Snippet } = $props();

  let el: HTMLDivElement;
  let downOutside = false;
  const id = $props.id();

  const focusable = () =>
    [...el.querySelectorAll<HTMLElement>('a[href], button, input, select, textarea, summary, [tabindex="0"]')].filter(
      (x) => !(x as HTMLButtonElement).disabled && x.getClientRects().length > 0,
    );

  // Only the top dialog reacts to keys: one can open over another.
  onMount(() => {
    const before = document.activeElement as HTMLElement | null;
    stack.push(id);
    if (!el.contains(document.activeElement)) {
      const first = el.querySelector<HTMLElement>('.body :is(input:not([type=checkbox], [type=radio], [type=file], [type=hidden], [readonly], :disabled), select:not(:disabled), textarea:not([readonly], :disabled))');
      (first ?? el).focus({ preventScroll: true });
    }
    return () => {
      stack.splice(stack.indexOf(id), 1);
      if (before?.isConnected) before.focus({ preventScroll: true });
    };
  });

  function onkey(e: KeyboardEvent) {
    if (stack.at(-1) !== id) return;
    if (e.key === 'Escape') {
      onclose();
    } else if (e.key === 'Tab') {
      const all = focusable();
      const at = all.indexOf(document.activeElement as HTMLElement);
      if (e.shiftKey ? at <= 0 : at === all.length - 1) {
        e.preventDefault();
        (e.shiftKey ? all.at(-1) : all[0])?.focus();
      }
    }
  }
</script>

<svelte:window onkeydown={onkey} />

<!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
<!-- A click counts only if it also began outside: selecting text in a field can end out here. -->
<div class="backdrop" onpointerdown={(e) => (downOutside = e.target === e.currentTarget)} onclick={(e) => downOutside && e.target === e.currentTarget && onclose()}>
  <div class="modal" bind:this={el} tabindex="-1" style="width:min({width}px, 94vw)" role="dialog" aria-modal="true" aria-label={title}>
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
    max-height: 80vh; outline: none; display: flex; flex-direction: column;
  }
  .head { display: flex; align-items: center; padding: 14px 16px 0; }
  .head h2 { margin: 0; }
  .body { padding: 14px 16px; overflow: auto; }
  .foot { padding: 12px 16px; border-top: 1px solid var(--line); display: flex; justify-content: flex-end; flex-wrap: wrap; gap: 8px; }
  @media (max-width: 820px) { .backdrop { padding-top: 4vh; } .modal { max-height: 90dvh; } }
</style>
