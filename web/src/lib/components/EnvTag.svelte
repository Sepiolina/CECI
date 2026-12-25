<script lang="ts">
  import { envByName, projects } from '../state.svelte';
  import Icon from './Icon.svelte';
  let { name }: { name: string } = $props();
  // The audit log writes "project/env".
  const env = $derived.by(() => {
    const [p, e] = name.split('/');
    return e ? projects.list.find((x) => x.name === p)?.envs.find((x) => x.name === e) : envByName(name);
  });
</script>

<span class="env" style="--c:{env?.color || 'var(--text-3)'}">
  <span class="dot" style="background:var(--c)"></span>{name}
  {#if env?.protected}<Icon name="lock" size={11} />{/if}
</span>

<style>
  .env {
    display: inline-flex; align-items: center; gap: 6px; height: 22px; padding: 0 8px; border-radius: 6px; font-size: 12px;
    font-weight: 550; text-transform: none; letter-spacing: normal; background: color-mix(in srgb, var(--c) 14%, transparent); color: var(--text); white-space: nowrap;
  }
</style>
