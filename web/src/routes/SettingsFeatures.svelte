<script lang="ts">
  import { onMount } from 'svelte';
  import { api, type FeatureName } from '../lib/api';
  import { passkeyProblem } from '../lib/passkey';
  import { ask, features, loadFeatures, toast, toastError } from '../lib/state.svelte';

  type Row = { name: FeatureName; title: string; what: string; when: string; off: string; used?: (n: number) => string };

  const count = (n: number, one: string, many = one + 's') => `${n} ${n === 1 ? one : many}`;

  const rows: Row[] = [
    {
      name: 'passkeys', title: 'Passkey sign-in',
      what: 'Sign in with a fingerprint, face or PIN instead of a password and code.',
      when: 'Needs a name with trusted HTTPS, such as https://ceci.internal. Turn it off if people open CECI at an IP address.',
      off: 'Nobody can sign in with a passkey, so everyone needs their password. Make sure you know yours. Passkeys are kept and work again when you turn this on.',
      used: (n) => `${count(n, 'person has', 'people have')} a passkey`,
    },
    {
      name: 'backup_downloads', title: 'Backup downloads',
      what: 'Owners can save a backup to their own computer, encrypted with a password.',
      when: 'Turn it off if the data must not leave the server.',
      off: 'The Download buttons go away. Backups are still made in the folder on the server.',
    },
    {
      name: 'acme', title: 'Public certificates (ACME)',
      what: "Order certificates that every browser trusts, for example from Let's Encrypt.",
      when: 'Needs a public domain and a way out to the internet. Turn it off on a closed network.',
      off: 'No new accounts or orders. Certificates you already have keep renewing.',
      used: (n) => count(n, 'certificate'),
    },
    {
      name: 'code_signing', title: 'Code signing',
      what: 'Sign releases and packages, and give out signer certificates.',
      when: 'Needs a license. Turn it off if you do not sign software with CECI.',
      off: 'Nothing new can be signed. Existing signatures stay valid and can still be revoked.',
    },
    {
      name: 'fleet', title: 'Fleet',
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

  let busy = $state(false);
  onMount(() => { loadFeatures().catch(toastError); });

  async function set(row: Row, on: boolean) {
    busy = true;
    try {
      if (!on && (await ask({ title: `Turn off ${row.title.toLowerCase().replace('(acme)', '(ACME)')}?`, message: row.off, confirm: 'Turn off', danger: true })) === null) return;
      await api.put(`/v1/features/${row.name}`, { on });
      toast(`${row.title} is ${on ? 'on' : 'off'}`);
    } catch (e) {
      toastError(e);
    } finally {
      await loadFeatures().catch(toastError);
      busy = false;
    }
  }
</script>

<div class="col" style="max-width:860px;gap:16px">
  <p class="faint small" style="margin:0">Turn off what you do not need. It disappears from the menus and the server refuses it. Nothing is deleted, and you can turn it on again at any time.</p>
  <div class="card flush">
    <table class="t">
      <tbody>
        {#each rows as row (row.name)}
          {@const f = features.map[row.name]}
          {#if f}
            <tr>
              <td>
                <b>{row.title}</b> {#if row.used && f.in_use}<span class="badge">{row.used(f.in_use)}</span>{/if}
                <div class="small">{row.what}</div>
                <div class="faint small">{row.when}</div>
                {#if row.name === 'passkeys' && f.on && passkeyProblem()}<div class="small" style="color:var(--warn)">Not usable from here: {passkeyProblem()}</div>{/if}
              </td>
              <td class="nowrap" style="text-align:right;width:150px">
                <label class="check">
                  <input type="checkbox" checked={f.on} disabled={f.fixed || busy} aria-label={row.title}
                    onclick={(e) => { e.preventDefault(); set(row, !f.on); }} />
                  {f.on ? 'On' : 'Off'}
                </label>
                {#if f.fixed}<div class="faint small">set in ceci.yaml</div>{/if}
              </td>
            </tr>
          {/if}
        {/each}
      </tbody>
    </table>
  </div>

  {#if features.config}
    <div>
      <h2 style="margin:0 0 4px">Set in ceci.yaml</h2>
      <p class="faint small" style="margin:0 0 8px">These are optional too, but they change how CECI starts or who can get in, so they are changed in the file on the server, followed by a restart.</p>
      <div class="card flush">
        <table class="t">
          <tbody>
            {#each inConfig as c (c.key)}
              <tr>
                <td>{c.title}</td>
                <td><code>{c.setting}</code></td>
                <td style="text-align:right;width:150px"><span class="badge" class:ok={features.config[c.key]}>{features.config[c.key] ? 'on' : 'off'}</span></td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </div>
  {/if}
</div>
