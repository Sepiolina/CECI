<script lang="ts">
  import { dialog } from '../state.svelte';
  import Modal from './Modal.svelte';

  let value = $state('');
  let inputEl: HTMLInputElement | undefined = $state();
  const d = $derived(dialog.current);

  $effect(() => {
    if (d) {
      value = d.input?.value ?? '';
      setTimeout(() => inputEl?.focus(), 20);
    }
  });

  const valid = $derived(
    !d?.input || ((!d.input.required || value.trim() !== '') && (d.input.match === undefined || value === d.input.match)),
  );

  function close(result: string | null) {
    d?.resolve(result);
    dialog.current = null;
  }
  function submit(e: Event) {
    e.preventDefault();
    if (valid) close(d?.input ? value.trim() : '');
  }
</script>

{#if d}
  <Modal title={d.title} onclose={() => close(null)} width={460}>
    <form id="ceci-dialog" onsubmit={submit} class="col">
      {#if d.message}<p class="muted" style="margin:0 0 4px">{d.message}</p>{/if}
      {#if d.input}
        <label class="field">
          {d.input.label}
          <input class="input" bind:this={inputEl} bind:value placeholder={d.input.placeholder} />
        </label>
      {/if}
    </form>
    {#snippet footer()}
      <button class="btn" onclick={() => close(null)}>Cancel</button>
      <button class="btn {d.danger ? 'danger solid' : 'primary'}" type="submit" form="ceci-dialog" disabled={!valid}>
        {d.confirm ?? 'OK'}
      </button>
    {/snippet}
  </Modal>
{/if}
