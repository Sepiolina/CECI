<script lang="ts">
  import type { Snippet } from 'svelte';
  import type { FeatureName } from '../api';
  import { link } from '../router.svelte';
  import { can, featureOn } from '../state.svelte';
  import Icon from './Icon.svelte';

  // Shown on the page of a feature that is turned off, which is only reachable by its address.
  let { name, children }: { name: FeatureName; children: Snippet } = $props();
</script>

{#if !featureOn(name)}
  <div class="card row" style="margin-bottom:14px" role="status">
    <Icon name="alert" size={14} />
    <span class="grow">{@render children()}</span>
    {#if can('owner')}<a href="/settings/features" use:link>Features</a>{/if}
  </div>
{/if}
