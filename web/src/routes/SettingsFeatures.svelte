<script lang="ts">
  import { onMount } from 'svelte';
  import { api, type FeatureName } from '../lib/api';
  import { passkeyProblem } from '../lib/passkey';
  import Icon from '../lib/components/Icon.svelte';
  import Switch from '../lib/components/Switch.svelte';
  import { ask, features, loadFeatures, toast, toastError } from '../lib/state.svelte';

  type Row = { name: FeatureName; icon: string; title: string; what: string; when: string; off: string; used?: (n: number) => string };

  const count = (n: number, one: string, many = one + 's') => `${n} ${n === 1 ? one : many}`;

  const rows: Row[] = [
    {
      name: 'passkeys', icon: 'user', title: 'Passkey sign-in',
      what: 'Sign in with a fingerprint, face or PIN instead of a password and code.',
      when: 'Needs a name with trusted HTTPS, such as https://ceci.internal. Turn it off if people open CECI at an IP address.',
      off: 'Nobody can sign in with a passkey, so everyone needs their password. Make sure you know yours. Passkeys are kept and work again when you turn this on.',
      used: (n) => `${count(n, 'person has', 'people have')} a passkey`,
    },
    {
      name: 'backup_downloads', icon: 'download', title: 'Backup downloads',
      what: 'Owners can save a backup to their own computer, encrypted with a password.',
      when: 'Turn it off if the data must not leave the server.',
      off: 'The Download buttons go away. Backups are still made in the folder on the server.',
    },
    {
      name: 'acme', icon: 'cert', title: 'Public certificates (ACME)',
      what: "Order certificates that every browser trusts, for example from Let's Encrypt.",
      when: 'Needs a public domain and a way out to the internet. Turn it off on a closed network.',
      off: 'No new accounts or orders. Certificates you already have keep renewing.',
      used: (n) => count(n, 'certificate'),
    },
    {
      name: 'code_signing', icon: 'edit', title: 'Code signing',
      what: 'Sign releases and packages, and give out signer certificates.',
      when: 'Needs a license. Turn it off if you do not sign software with CECI.',
      off: 'Nothing new can be signed. Existing signatures stay valid and can still be revoked.',
    },
    {
      name: 'fleet', icon: 'server', title: 'Fleet',
      what: 'Enroll many machines with one token and see them in a list.',
      when: 'Needs a license. Turn it off if you add your servers one at a time.',
      off: 'No new machines can join. Machines that already joined keep working and renewing, and can still be revoked.',
      used: (n) => count(n, 'machine'),
    },
  ];

  const inConfig = [
    { key: 'oidc', title: 'Single sign-on', setting: 'auth.oidc.enabled' },
    { key: 'totp_required', title: 'Two-factor sign-in required for everyone', setting: 'auth.totp' },
    { key: 'mtls', title: 'Apps connecting with certificates (mTLS)', setting: 'mtls_listen' },
    { key: 'backups', title: 'Scheduled backups', setting: 'backup.schedule' },
    { key: 'metrics', title: 'Prometheus metrics', setting: 'metrics.enabled' },
  ] as const;

  const onCount = $derived(rows.filter((r) => features.map[r.name]?.on).length);
  onMount(() => { loadFeatures().catch(toastError); });

  async function set(row: Row, on: boolean) {
    try {
      if (!on && (await ask({ title: `Turn off ${row.title.toLowerCase().replace('(acme)', '(ACME)')}?`, message: row.off, confirm: 'Turn off', danger: true })) === null) return;
      await api.put(`/v1/features/${row.name}`, { on });
      toast(`${row.title} is ${on ? 'on' : 'off'}`);
    } catch (e) {
      toastError(e);
    }
    await loadFeatures().catch(toastError);
  }
</script>

<div class="page-col">
  <section>
    <div class="head">
      <div class="grow">
        <h2>Optional features</h2>
        <p class="muted">Turn off what you do not need. It disappears from the menus and the server refuses it. Nothing is deleted.</p>
      </div>
      {#if features.config}<span class="faint small nowrap">{onCount} of {rows.length} on</span>{/if}
    </div>
    <div class="card flush">
      {#each rows as row (row.name)}
        {@const f = features.map[row.name]}
        {#if f}
          {@const problem = row.name === 'passkeys' && f.on ? passkeyProblem() : ''}
          <div class="item" class:off={!f.on}>
            <span class="tile"><Icon name={row.icon} size={18} /></span>
            <div class="grow">
              <div class="title">
                <b>{row.title}</b>
                {#if row.used && f.in_use}<span class="badge">{row.used(f.in_use)}</span>{/if}
                {#if f.fixed}<span class="badge">set in ceci.yaml</span>{/if}
              </div>
              <div class="muted">{row.what}</div>
              <div class="hint">{row.when}</div>
              {#if problem}<div class="problem"><Icon name="alert" size={13} /> <span>{problem}</span></div>{/if}
            </div>
            <Switch label={row.title} checked={f.on} locked={f.fixed} onchange={(on) => set(row, on)} />
          </div>
        {/if}
      {/each}
    </div>
  </section>

  {#if features.config}
    <section>
      <h2>Set on the server</h2>
      <p class="muted">Also optional, but a mistake here could lock people out or cut off apps. Change these in <code>ceci.yaml</code>, then restart CECI.</p>
      <div class="card flush">
        {#each inConfig as c (c.key)}
          {@const on = features.config[c.key]}
          <div class="item compact">
            <span class="dot" style="background:{on ? 'var(--ok)' : 'var(--text-3)'}"></span>
            <div class="grow setting"><span>{c.title}</span> <code class="faint">{c.setting}</code></div>
            <span class="small" class:faint={!on}>{on ? 'On' : 'Off'}</span>
          </div>
        {/each}
      </div>
    </section>
  {/if}
</div>

<style>
  .page-col { max-width: 760px; display: flex; flex-direction: column; gap: 28px; }
  .head { display: flex; align-items: flex-end; gap: 16px; }
  .head .small { margin-bottom: 12px; }
  h2 { margin: 0 0 4px; }
  p { margin: 0 0 12px; font-size: 13px; }
  .item { display: flex; align-items: center; gap: 14px; padding: 16px; font-size: 13px; }
  .item + .item { border-top: 1px solid var(--line); }
  .item.compact { padding: 10px 16px; }
  .tile {
    flex: none; align-self: flex-start; width: 36px; height: 36px; border-radius: 10px; display: grid; place-items: center;
    color: var(--accent-2); background: color-mix(in srgb, var(--accent) 15%, transparent); transition: color 0.18s, background 0.18s;
  }
  .off .tile { color: var(--text-3); background: var(--bg-3); }
  .title { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 8px; min-height: 20px; margin-bottom: 2px; font-size: 14px; }
  .title b { font-weight: 600; }
  .off .title b { color: var(--text-2); }
  .hint { margin-top: 2px; font-size: 12px; color: var(--text-3); }
  .problem { display: flex; gap: 6px; margin-top: 6px; font-size: 12px; color: var(--warn); }
  .problem :global(svg) { margin-top: 2px; }
  .setting { display: flex; flex-wrap: wrap; align-items: baseline; gap: 2px 10px; }
</style>
