<script lang="ts">
  import { onMount } from 'svelte';
  import { api, setUnauthorizedHandler } from './lib/api';
  import { link, match, navigate, route } from './lib/router.svelte';
  import { can, envByName, loadEnvs, loadMe, session, setMe, toastError, toggleTheme, ui } from './lib/state.svelte';
  import { shortcut } from './lib/util';
  import Icon from './lib/components/Icon.svelte';
  import Toasts from './lib/components/Toasts.svelte';
  import Dialog from './lib/components/Dialog.svelte';
  import CommandPalette from './lib/components/CommandPalette.svelte';
  import Login from './routes/Login.svelte';
  import Dashboard from './routes/Dashboard.svelte';
  import Configs from './routes/Configs.svelte';
  import ConfigEdit from './routes/ConfigEdit.svelte';
  import Compare from './routes/Compare.svelte';
  import Collections from './routes/Collections.svelte';
  import CollectionView from './routes/CollectionView.svelte';
  import Audit from './routes/Audit.svelte';
  import Settings from './routes/Settings.svelte';

  setUnauthorizedHandler(() => {
    if (session.me) setMe(null);
  });

  onMount(async () => {
    await loadMe();
    if (session.me) await loadEnvs().catch(toastError);
  });

  $effect(() => {
    document.documentElement.dataset.theme = ui.theme;
  });

  async function logout() {
    try {
      await api.post('/v1/auth/logout');
    } catch {}
    setMe(null);
    navigate('/');
  }

  async function onLogin() {
    await loadEnvs().catch(toastError);
  }

  function onkey(e: KeyboardEvent) {
    if (session.me && shortcut(e, 'k')) {
      e.preventDefault();
      ui.paletteOpen = !ui.paletteOpen;
    }
  }

  const nav = $derived([
    { href: '/', label: 'Dashboard', icon: 'home', show: true },
    { href: '/configs', label: 'Configs', icon: 'file', show: true },
    { href: '/compare', label: 'Compare', icon: 'columns', show: true },
    { href: '/collections', label: 'Collections', icon: 'db', show: true },
    { href: '/certificates', label: 'Certificates', icon: 'shield', show: true, soon: true },
    { href: '/audit', label: 'Audit log', icon: 'list', show: can('audit') },
    { href: '/settings', label: 'Settings', icon: 'cog', show: true },
  ]);

  function active(href: string) {
    return href === '/' ? route.path === '/' : route.path.startsWith(href);
  }

  const tint = $derived(ui.activeEnv ? envByName(ui.activeEnv) : undefined);
  const p = $derived(route.path);
</script>

<svelte:window onkeydown={onkey} />

{#if !session.loaded}
  <div class="boot faint">Loading…</div>
{:else if !session.me}
  <Login onlogin={onLogin} />
{:else}
  <div class="shell">
    <aside class="side">
      <a class="brand" href="/" use:link>
        <img src="/favicon.svg" alt="" width="26" height="26" />
        <span>CECI</span>
      </a>
      <button class="search-btn" onclick={() => (ui.paletteOpen = true)}>
        <Icon name="search" size={14} /> <span class="grow">Search…</span> <kbd>⌘K</kbd>
      </button>
      <nav>
        {#each nav.filter((n) => n.show) as n}
          <a href={n.href} use:link class:on={active(n.href)}>
            <Icon name={n.icon} /> <span class="grow">{n.label}</span>
            {#if n.soon}<span class="badge">soon</span>{/if}
          </a>
        {/each}
      </nav>
      <div class="side-foot">
        <div class="who">
          <Icon name="user" size={14} />
          <span class="grow ellipsis">{session.me.principal.display_name || session.me.principal.name}</span>
        </div>
        <button class="btn ghost icon sm" onclick={toggleTheme} title="Toggle theme"><Icon name={ui.theme === 'dark' ? 'sun' : 'moon'} size={15} /></button>
        <button class="btn ghost icon sm" onclick={logout} title="Sign out"><Icon name="logout" size={15} /></button>
      </div>
    </aside>

    <main class="main" style={tint ? `--tint:${tint.color || 'var(--accent)'}` : ''} class:tinted={!!tint}>
      {#if tint}
        <div class="envbar">
          <span class="dot" style="background:var(--tint)"></span>
          Working in <b>{tint.name}</b>
          {#if tint.protected}<span class="badge err"><Icon name="lock" size={11} /> protected — changes need a reason</span>{/if}
        </div>
      {/if}
      {#key p}
        {#if match('/', p)}
          <Dashboard />
        {:else if match('/configs/:env/:name', p)}
          {@const m = match('/configs/:env/:name', p)!}
          <ConfigEdit env={m.env} name={m.name} />
        {:else if match('/configs', p)}
          <Configs />
        {:else if match('/compare', p)}
          <Compare />
        {:else if match('/collections/:env/:name', p)}
          {@const m = match('/collections/:env/:name', p)!}
          <CollectionView env={m.env} name={m.name} />
        {:else if match('/collections', p)}
          <Collections />
        {:else if match('/audit', p)}
          <Audit />
        {:else if match('/settings/:tab?', p)}
          <Settings tab={match('/settings/:tab?', p)!.tab ?? 'environments'} />
        {:else if match('/certificates', p)}
          <div class="page">
            <div class="empty card">
              <div class="big">Certificates arrive in milestone 2</div>
              Internal CA, certificate tracking with expiry alerts, downloadable bundles and mTLS.
            </div>
          </div>
        {:else}
          <div class="page"><div class="empty"><div class="big">Page not found</div><a href="/" use:link>Back to the dashboard</a></div></div>
        {/if}
      {/key}
    </main>
  </div>
  <CommandPalette onlogout={logout} />
{/if}

<Dialog />
<Toasts />

<style>
  .boot { height: 100vh; display: grid; place-items: center; }
  .shell { display: grid; grid-template-columns: 228px 1fr; min-height: 100vh; }
  .side {
    position: sticky; top: 0; height: 100vh; display: flex; flex-direction: column; gap: 6px;
    padding: 14px 10px; background: var(--bg-2); border-right: 1px solid var(--line);
  }
  .brand { display: flex; align-items: center; gap: 10px; padding: 4px 8px 10px; color: var(--text); font-weight: 700; letter-spacing: 0.06em; }
  .brand:hover { text-decoration: none; }
  .search-btn {
    display: flex; align-items: center; gap: 8px; height: 32px; padding: 0 8px; margin-bottom: 8px;
    border: 1px solid var(--line); border-radius: var(--radius); background: var(--bg); color: var(--text-3); cursor: pointer; font-size: 13px;
  }
  nav { display: flex; flex-direction: column; gap: 2px; }
  nav a { display: flex; align-items: center; gap: 10px; padding: 7px 10px; border-radius: 7px; color: var(--text-2); font-size: 13.5px; }
  nav a:hover { background: var(--bg-hover); color: var(--text); text-decoration: none; }
  nav a.on { background: color-mix(in srgb, var(--accent) 16%, transparent); color: var(--text); }
  nav a.on :global(svg) { color: var(--accent-2); }
  .side-foot { margin-top: auto; display: flex; align-items: center; gap: 2px; padding: 8px 4px 0; border-top: 1px solid var(--line); }
  .who { display: flex; align-items: center; gap: 8px; flex: 1; min-width: 0; color: var(--text-2); font-size: 13px; padding-left: 4px; }
  .main { min-width: 0; }
  .main.tinted { box-shadow: inset 0 3px 0 var(--tint); }
  .envbar {
    display: flex; align-items: center; gap: 8px; padding: 8px 28px; font-size: 12.5px; color: var(--text-2);
    background: color-mix(in srgb, var(--tint) 9%, transparent); border-bottom: 1px solid var(--line);
  }
  @media (max-width: 820px) {
    .shell { grid-template-columns: 1fr; }
    .side { position: static; height: auto; flex-direction: row; flex-wrap: wrap; align-items: center; }
    .side nav { flex-direction: row; flex-wrap: wrap; }
    .search-btn, .side-foot { display: none; }
  }
</style>
