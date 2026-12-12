<script lang="ts">
  import { onMount } from 'svelte';
  import { api, type NotifySettings, type Webhook } from '../lib/api';
  import { toast, toastError } from '../lib/state.svelte';
  import Icon from '../lib/components/Icon.svelte';

  let s = $state<NotifySettings | null>(null);
  let days = $state('');
  let saving = $state(false);
  let testing = $state(false);

  onMount(async () => {
    try {
      s = await api.get<NotifySettings>('/v1/settings/notify');
      days = s.expiry_days.join(', ');
    } catch (e) {
      toastError(e);
    }
  });

  const formats: { id: Webhook['format']; label: string; hint: string }[] = [
    { id: 'slack', label: 'Slack', hint: 'Incoming webhook URL' },
    { id: 'discord', label: 'Discord', hint: 'Channel webhook URL' },
    { id: 'ntfy', label: 'ntfy', hint: 'e.g. https://ntfy.sh/your-topic' },
    { id: 'json', label: 'JSON', hint: 'POSTs {event, certificate or license_id, days_left, not_after, text}' },
  ];

  async function save(e?: Event) {
    e?.preventDefault();
    if (!s) return;
    saving = true;
    try {
      const expiry_days = days.split(/[\s,]+/).filter(Boolean).map(Number);
      if (expiry_days.some((d) => !Number.isInteger(d))) throw new Error('Days must be whole numbers, e.g. 30, 7, 1');
      s = await api.put<NotifySettings>('/v1/settings/notify', { expiry_days, webhooks: s.webhooks.filter((w) => w.url.trim()) });
      days = s.expiry_days.join(', ');
      toast('Notification settings saved');
    } catch (err) {
      toastError(err);
    } finally {
      saving = false;
    }
  }

  async function test() {
    testing = true;
    try {
      await save();
      await api.post('/v1/settings/notify/test');
      toast('Test message sent');
    } catch (err) {
      toastError(err);
    } finally {
      testing = false;
    }
  }
</script>

{#if s}
  <form class="card col" style="max-width:760px;gap:16px" onsubmit={save}>
    <div>
      <h2 style="margin:0 0 4px">Certificate expiry alerts</h2>
      <p class="faint small" style="margin:0">CECI checks every 5 minutes and sends one message when a certificate crosses each threshold, and once when it expires. Renewed certificates start fresh.</p>
    </div>
    <label class="field" style="max-width:320px">Notify this many days before expiry
      <input class="input" bind:value={days} placeholder="30, 7, 1" />
    </label>
    <div class="field">
      <span>Webhooks <span class="hint">· stored encrypted, since webhook URLs often contain secrets</span></span>
      {#each s.webhooks as w, i}
        <div class="row">
          <select class="input" style="width:120px" bind:value={w.format}>
            {#each formats as f}<option value={f.id}>{f.label}</option>{/each}
          </select>
          <input class="input mono grow" bind:value={w.url} placeholder={formats.find((f) => f.id === w.format)?.hint} required />
          <button type="button" class="btn ghost icon" title="Remove" onclick={() => s!.webhooks.splice(i, 1)}><Icon name="trash" size={14} /></button>
        </div>
      {:else}
        <div class="faint small">No webhooks yet: alerts are only shown in CECI.</div>
      {/each}
      <div><button type="button" class="btn sm" onclick={() => s!.webhooks.push({ url: '', format: 'slack' })}><Icon name="plus" size={13} /> Add webhook</button></div>
    </div>
    <div class="row">
      <button type="button" class="btn" onclick={test} disabled={testing || !s.webhooks.length}><Icon name="bell" /> {testing ? 'Sending…' : 'Save & send test'}</button>
      <button class="btn primary right" disabled={saving}>Save</button>
    </div>
  </form>
{/if}
