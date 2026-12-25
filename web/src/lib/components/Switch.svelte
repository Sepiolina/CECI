<script lang="ts">
  import Icon from './Icon.svelte';

  // An on/off switch for settings that apply at once (in a form with a Save
  // button, use a checkbox). It shows `checked` and nothing else: it moves when
  // the change is done, and stays put when that fails or is cancelled.
  let { checked, label, onchange, disabled = false, locked = false, size = 'md' }: {
    checked: boolean;
    label: string; // for screen readers
    onchange: (on: boolean) => unknown; // may return a promise: busy until it settles
    disabled?: boolean;
    locked?: boolean; // decided somewhere else: shows a lock
    size?: 'sm' | 'md';
  } = $props();

  let busy = $state(false);
  let el: HTMLButtonElement;

  async function flip() {
    if (busy) return;
    busy = true;
    try {
      await onchange(!checked);
    } finally {
      busy = false;
      if (document.activeElement === document.body) el?.focus(); // a dialog took the focus
    }
  }
</script>

<button bind:this={el} type="button" role="switch" class="switch {size}" class:busy class:locked aria-checked={checked} aria-label={label} aria-busy={busy}
  disabled={disabled || locked} onclick={flip}>
  <span class="thumb">{#if locked}<Icon name="lock" size={size === 'sm' ? 8 : 11} />{/if}</span>
</button>

<style>
  .switch {
    --w: 40px; --h: 24px; --t: 18px;
    position: relative; flex: none; width: var(--w); height: var(--h); padding: 0; border: 0; border-radius: 999px;
    background: var(--switch-off); cursor: pointer; vertical-align: middle; transition: background 0.18s;
  }
  /* A larger target than the picture, for fingers. */
  .switch::after { content: ''; position: absolute; inset: -8px; border-radius: inherit; }
  .switch.sm { --w: 30px; --h: 18px; --t: 12px; }
  .switch.sm::after { inset: -4px; }
  .switch:hover:not(:disabled) { background: color-mix(in srgb, var(--switch-off) 82%, var(--text)); }
  .switch[aria-checked='true'] { background: var(--accent); }
  .switch[aria-checked='true']:hover:not(:disabled) { background: color-mix(in srgb, var(--accent) 88%, white); }
  .switch:focus-visible { outline: 2px solid var(--accent-2); outline-offset: 2px; }
  .switch:disabled { cursor: not-allowed; opacity: 0.55; }

  .thumb {
    position: absolute; top: 3px; left: 3px; width: var(--t); height: var(--t); border-radius: 999px;
    display: grid; place-items: center; background: #fff; color: #50566a; box-shadow: 0 1px 3px rgba(0, 0, 0, 0.35);
    transition: transform 0.2s cubic-bezier(0.3, 1.3, 0.6, 1), width 0.15s;
  }
  .switch[aria-checked='true'] .thumb { transform: translateX(calc(var(--w) - var(--t) - 6px)); }
  /* Pressed: the thumb stretches towards the other side. */
  .switch:active:not(:disabled) .thumb { width: calc(var(--t) + 4px); }
  .switch[aria-checked='true']:active:not(:disabled) .thumb { transform: translateX(calc(var(--w) - var(--t) - 10px)); }
  .busy .thumb { animation: wait 0.9s ease-in-out infinite; }
  @keyframes wait { 50% { opacity: 0.55; } }

  @media (prefers-reduced-motion: reduce) {
    .switch, .thumb { transition: none; }
    .busy .thumb { animation: none; }
  }
  @media (forced-colors: active) {
    .switch { border: 1px solid ButtonText; }
    .switch[aria-checked='true'] { background: Highlight; forced-color-adjust: none; }
    .thumb { background: ButtonText; }
  }
</style>
