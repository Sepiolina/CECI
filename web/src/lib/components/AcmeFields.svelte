<script lang="ts">
  // Account, solver and CA profile: the part every ACME order shares.
  import { onMount } from 'svelte';
  import { api, enc, type AcmeAccount, type AcmeDirectory, type AcmeSolver } from '../api';
  import { solverKinds } from '../acme';
  import { can, toastError } from '../state.svelte';

  let {
    account = $bindable(''),
    solver = $bindable(''),
    profile = $bindable(''),
    ready = $bindable(false),
  }: { account: string; solver: string; profile: string; ready?: boolean } = $props();

  let accounts = $state<AcmeAccount[] | null>(null);
  let solvers = $state<AcmeSolver[]>([]);
  let dir = $state<AcmeDirectory | null>(null);
  const owner = $derived(can('owner'));

  onMount(async () => {
    try {
      const [a, s] = await Promise.all([
        api.get<{ accounts: AcmeAccount[] }>('/v1/acme/accounts'),
        api.get<{ solvers: AcmeSolver[] }>('/v1/acme/solvers'),
      ]);
      accounts = a.accounts;
      solvers = s.solvers;
      if (!account && accounts.length) account = accounts[0].name;
      ready = accounts.length > 0;
    } catch (e) {
      toastError(e);
    }
  });

  // Only owners may ask the CA for its profiles; others can type one.
  $effect(() => {
    const url = accounts?.find((a) => a.name === account)?.directory;
    dir = null;
    if (!owner || !url) return;
    let stale = false;
    api.get<AcmeDirectory>(`/v1/acme/directory?url=${enc(url)}`).then((d) => { if (!stale) dir = d; }, () => {});
    return () => { stale = true; };
  });
  const profiles = $derived(Object.entries(dir?.profiles ?? {}));
  const chosen = $derived(solvers.find((s) => s.name === solver));
</script>

{#if accounts && !accounts.length}
  <p class="full muted" style="margin:0">There is no account at a public CA yet. {#if owner}<a href="/settings/acme">Add one in Settings → ACME</a>, for example for Let's Encrypt.{:else}An owner can add one in Settings → ACME.{/if}</p>
{:else}
  <label class="field">Account
    <select class="input" bind:value={account} required>
      {#each accounts ?? [] as a (a.name)}<option value={a.name}>{a.name}</option>{/each}
    </select>
  </label>
  <label class="field">Proof of control
    <select class="input" bind:value={solver}>
      <option value="">HTTP, answered by CECI</option>
      {#each solvers as s (s.name)}<option value={s.name}>{s.name} · {solverKinds[s.kind]}</option>{/each}
    </select>
    <span class="hint">{#if !chosen}The CA must reach every name on port 80. For internal names, use a DNS solver.{:else if chosen.domains.length}Only for {chosen.domains.join(', ')} and names below.{:else}May answer for any name.{/if}</span>
  </label>
  <label class="field">CA profile
    {#if profiles.length}
      <select class="input" bind:value={profile}>
        <option value="">default</option>
        {#each profiles as [id]}<option value={id}>{id}</option>{/each}
      </select>
    {:else}
      <input class="input mono" bind:value={profile} placeholder="default" />
    {/if}
    <span class="hint">The CA's lifetime and rules. By default tlsserver (45 days) when the CA offers it.</span>
  </label>
{/if}
