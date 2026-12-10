<script lang="ts">
  import { untrack } from 'svelte';
  import { api, ApiError, type ConfigFile, type PrincipalInfo, type Project } from '../lib/api';
  import { navigate } from '../lib/router.svelte';
  import { ask, toast, toastError } from '../lib/state.svelte';
  import { copy } from '../lib/util';
  import Icon from '../lib/components/Icon.svelte';
  import Modal from '../lib/components/Modal.svelte';

  let { project, configs, onclose, ondone }: { project: Project; configs: ConfigFile[]; onclose: () => void; ondone: () => void } = $props();

  // The form starts from the project's values; later prop changes don't reset it.
  const init = untrack(() => ({
    env: project.envs.find((e) => e.name === 'dev')?.name ?? project.envs[0]?.name ?? '',
    name: project.name.slice(0, 40),
  }));
  let name = $state(init.name);
  let env = $state(init.env);
  let write = $state(false);
  let method = $state<'token' | 'cert'>('token');
  let busy = $state(false);
  let result = $state<{ token: string; service: string; env: string } | null>(null);
  let tab = $state('env');

  const scope = (e: string) => `proj/${project.name}/env/${e}/**`;

  // Find or create the service, making sure it can reach project/env.
  async function ensureService(): Promise<string> {
    const binding = { role: 'service', scope: scope(env) };
    try {
      await api.post('/v1/principals', { kind: 'service', name, display_name: name, bindings: [binding] });
      return name;
    } catch (e) {
      if (!(e instanceof ApiError) || e.status !== 409) throw e;
    }
    const all = await api.get<PrincipalInfo[]>('/v1/principals');
    const svc = all.find((p) => p.name === name);
    if (!svc || svc.kind !== 'service') throw new Error(`“${name}” is already used by a person. Pick another app name.`);
    if (!svc.bindings.some((b) => b.scope === binding.scope || b.scope === '*')) {
      const ok = await ask({
        title: `“${name}” already exists`,
        message: `Give the existing app “${name}” access to ${project.title} › ${env} as well? It keeps the access it has now.`,
        confirm: 'Give access',
      });
      if (ok === null) throw new Error('cancelled');
      await api.patch(`/v1/principals/${svc.id}`, { bindings: [...svc.bindings, binding] });
    }
    return svc.name;
  }

  async function submit(e: Event) {
    e.preventDefault();
    busy = true;
    try {
      const svc = await ensureService();
      if (method === 'cert') {
        onclose();
        ondone();
        navigate(`/certificates?issue=${encodeURIComponent(svc)}`);
        return;
      }
      const g = scope(env);
      const t = await api.post<{ token: string }>('/v1/tokens', {
        principal_id: (await api.get<PrincipalInfo[]>('/v1/principals')).find((p) => p.name === svc)!.id,
        name: `${project.name}/${env}`,
        scopes: write ? [] : [`${g}:read`, `${g}:reveal`],
      });
      result = { token: t.token, service: svc, env };
      ondone();
    } catch (err) {
      if (!(err instanceof Error && err.message === 'cancelled')) toastError(err);
    } finally {
      busy = false;
    }
  }

  const origin = location.origin;
  const cfg = $derived(configs.find((c) => c.env === result?.env)?.name ?? 'app.env');
  const base = $derived(result ? `${origin}/v1/projects/${project.name}/envs/${result.env}` : '');
  const snippets = $derived(
    result
      ? [
          {
            id: 'env',
            label: 'Download a .env file',
            code: `export CECI_TOKEN=${result.token}\n\ncurl -fsS -H "Authorization: Bearer $CECI_TOKEN" \\\n  "${base}/configs/${cfg}?format=dotenv" > .env`,
          },
          {
            id: 'run',
            label: 'Start your app with it',
            code: `export CECI_SERVER=${origin}\nexport CECI_TOKEN=${result.token}\n\n# puts every value from ${cfg} into the app's environment\nceci run --project ${project.name} --env ${result.env} --config ${cfg} -- npm start`,
          },
          {
            id: 'node',
            label: 'Node.js',
            code: `const res = await fetch("${base}/configs/${cfg}?format=json", {\n  headers: { Authorization: "Bearer " + process.env.CECI_TOKEN },\n});\nconst config = await res.json();`,
          },
          {
            id: 'python',
            label: 'Python',
            code: `import os, requests\nconfig = requests.get(\n    "${base}/configs/${cfg}?format=json",\n    headers={"Authorization": "Bearer " + os.environ["CECI_TOKEN"]},\n).json()`,
          },
        ]
      : [],
  );
  const current = $derived(snippets.find((s) => s.id === tab) ?? snippets[0]);
</script>

<Modal title={result ? `${result.service} is connected` : 'Connect an app'} {onclose} width={620}>
  {#if !result}
    <form id="connect-app" class="col" onsubmit={submit}>
      <p class="faint lead">An app (a website, API, worker…) gets its own login so it can read this project's settings. You can remove it any time.</p>
      <label class="field">
        <span>App name</span>
        <input class="input mono" bind:value={name} required pattern="[a-z0-9][a-z0-9._\-]*" maxlength="64" placeholder="e.g. shop-api" />
        <span class="hint">Lowercase letters, digits and dashes. It shows up in the audit log.</span>
      </label>

      <div class="field">
        <span>Which environment?</span>
        <div class="chips">
          {#each project.envs as e}
            <button type="button" class="chip" class:on={env === e.name} onclick={() => (env = e.name)}>
              <span class="dot" style="background:{e.color || 'var(--text-3)'}"></span>{e.name}
              {#if e.protected}<Icon name="lock" size={11} />{/if}
            </button>
          {/each}
        </div>
      </div>

      <div class="field">
        <span>What may it do?</span>
        <div class="chips">
          <button type="button" class="chip" class:on={!write} onclick={() => (write = false)}>Read settings and data <span class="faint small">(recommended)</span></button>
          <button type="button" class="chip" class:on={write} onclick={() => (write = true)}>Read and change</button>
        </div>
      </div>

      <div class="field">
        <span>How does it sign in?</span>
        <div class="cards">
          <button type="button" class="card" class:on={method === 'token'} onclick={() => (method = 'token')}>
            <Icon name="key" size={18} />
            <b>Secret token</b>
            <span class="faint small">Easiest. One value to put in your app's environment.</span>
          </button>
          <button type="button" class="card" class:on={method === 'cert'} onclick={() => (method = 'cert')}>
            <Icon name="cert" size={18} />
            <b>Certificate (mTLS)</b>
            <span class="faint small">No shared secret; renews itself. Takes one more step.</span>
          </button>
        </div>
      </div>
    </form>
  {:else}
    <div class="col">
      <div class="secret">
        <div class="row">
          <Icon name="key" size={15} />
          <b class="grow">Secret token for {result.service}</b>
          <button class="btn sm" onclick={() => copy(result!.token).then(() => toast('Token copied'))}><Icon name="copy" size={13} /> Copy</button>
        </div>
        <code class="tok">{result.token}</code>
        <span class="warn small"><Icon name="alert" size={12} /> Copy it now. CECI only shows it once; you can always make a new one.</span>
      </div>

      <div>
        <div class="tabs">
          {#each snippets as s}
            <button class:on={current?.id === s.id} onclick={() => (tab = s.id)}>{s.label}</button>
          {/each}
        </div>
        <div class="code">
          <pre>{current?.code}</pre>
          <button class="btn icon sm" title="Copy" onclick={() => copy(current?.code ?? '').then(() => toast('Copied'))}><Icon name="copy" size={14} /></button>
        </div>
        {#if !configs.some((c) => c.env === result?.env)}
          <p class="faint small">There is no config file in {result.env} yet; the examples use <code>app.env</code>. Add one on the Config files page.</p>
        {/if}
      </div>
    </div>
  {/if}
  {#snippet footer()}
    {#if !result}
      <button class="btn" onclick={onclose}>Cancel</button>
      <button class="btn primary" form="connect-app" disabled={busy || !name || !env}>
        <Icon name="plug" size={14} /> {method === 'cert' ? 'Next: certificate' : 'Connect'}
      </button>
    {:else}
      <button class="btn primary" onclick={onclose}>Done</button>
    {/if}
  {/snippet}
</Modal>

<style>
  .col { display: flex; flex-direction: column; gap: 16px; }
  .lead { margin: 0; font-size: 13.5px; }
  .field { display: flex; flex-direction: column; gap: 6px; font-size: 13px; color: var(--text-2); }
  .field > span:first-child { font-weight: 600; color: var(--text); }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; }
  .chip {
    display: inline-flex; align-items: center; gap: 7px; padding: 7px 12px; border: 1px solid var(--line); border-radius: 999px;
    background: none; color: var(--text-2); font: inherit; font-size: 13px; cursor: pointer;
  }
  .chip.on { border-color: var(--accent); background: color-mix(in srgb, var(--accent) 12%, transparent); color: var(--text); }
  .dot { width: 8px; height: 8px; border-radius: 50%; }
  .cards { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
  .card {
    display: flex; flex-direction: column; align-items: flex-start; gap: 4px; padding: 12px; text-align: left;
    border: 1px solid var(--line); border-radius: 10px; background: none; color: var(--text); font: inherit; cursor: pointer;
  }
  .card.on { border-color: var(--accent); background: color-mix(in srgb, var(--accent) 9%, transparent); }
  .card :global(svg) { color: var(--accent-2); }
  .secret { display: flex; flex-direction: column; gap: 8px; padding: 12px; border: 1px solid color-mix(in srgb, var(--ok, #22c55e) 45%, var(--line)); border-radius: 10px; background: color-mix(in srgb, var(--ok, #22c55e) 7%, transparent); }
  .secret .row { gap: 8px; align-items: center; }
  .tok { font-size: 13px; word-break: break-all; padding: 8px 10px; background: var(--bg); border-radius: 7px; border: 1px solid var(--line); }
  .warn { display: flex; align-items: center; gap: 6px; color: var(--warn, #f59e0b); }
  .tabs { display: flex; flex-wrap: wrap; gap: 2px; margin-bottom: 6px; }
  .tabs button { padding: 6px 10px; border: 0; border-radius: 7px; background: none; color: var(--text-2); font: inherit; font-size: 12.5px; cursor: pointer; }
  .tabs button.on { background: var(--bg-hover); color: var(--text); }
  .code { position: relative; }
  .code pre { margin: 0; padding: 12px 44px 12px 12px; background: var(--bg); border: 1px solid var(--line); border-radius: 9px; font-size: 12.5px; white-space: pre-wrap; word-break: break-all; }
  .code .btn { position: absolute; top: 8px; right: 8px; }
</style>
