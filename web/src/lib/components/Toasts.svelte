<script lang="ts">
  import { toasts, dismiss } from '../state.svelte';
  import Icon from './Icon.svelte';
</script>

<div class="toasts" aria-live="polite">
  {#each toasts as t (t.id)}
    <div class="toast {t.kind}">
      <Icon name={t.kind === 'err' ? 'alert' : t.kind === 'ok' ? 'check' : 'activity'} />
      <span class="grow">{t.msg}</span>
      {#if t.action}
        <button class="btn sm" onclick={() => { t.action!.fn(); dismiss(t.id); }}>{t.action.label}</button>
      {/if}
      <button class="btn ghost icon sm" onclick={() => dismiss(t.id)} aria-label="Dismiss"><Icon name="x" size={14} /></button>
    </div>
  {/each}
</div>

<style>
  .toasts { position: fixed; bottom: 18px; right: 18px; display: flex; flex-direction: column; gap: 8px; z-index: 60; width: min(420px, 92vw); }
  .toast {
    display: flex; align-items: center; gap: 10px; padding: 10px 10px 10px 14px; border-radius: 10px;
    background: var(--bg-2); border: 1px solid var(--line); box-shadow: var(--shadow); animation: fade-in 0.15s ease-out;
  }
  .toast.ok :global(svg:first-child) { color: var(--ok); }
  .toast.err { border-color: color-mix(in srgb, var(--err) 50%, var(--line)); }
  .toast.err :global(svg:first-child) { color: var(--err); }
  .toast.info :global(svg:first-child) { color: var(--info); }
</style>
