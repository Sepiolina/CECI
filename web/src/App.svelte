<script lang="ts">
  import { onMount } from 'svelte';
  import { api, setUnauthorizedHandler } from './lib/api';
  import { href, isProjectPath, link, match, navigate, route } from './lib/router.svelte';
  import { can, currentProject, envByName, envs, featureOn, license, loadEnvs, loadFeatures, loadLicense, loadMe, loadProjects, projects, projectTitle, session, setLicense, setMe, setProject, toastError, toggleTheme, ui } from './lib/state.svelte';
  import { keyLabel, shortcut } from './lib/util';
  import Icon from './lib/components/Icon.svelte';
  import Toasts from './lib/components/Toasts.svelte';
  import Dialog from './lib/components/Dialog.svelte';
  import CommandPalette from './lib/components/CommandPalette.svelte';
  import Login from './routes/Login.svelte';
  import Dashboard from './routes/Dashboard.svelte';
  import ProjectHome from './routes/ProjectHome.svelte';
  import ProjectSwitcher from './lib/components/ProjectSwitcher.svelte';
  import NewProject from './routes/NewProject.svelte';
  import Configs from './routes/Configs.svelte';
  import Approvals from './routes/Approvals.svelte';
  import Signing from './routes/Signing.svelte';
  import Fleet from './routes/Fleet.svelte';
  import TwoFactor from './lib/components/TwoFactor.svelte';
  import ConfigEdit from './routes/ConfigEdit.svelte';
  import Compare from './routes/Compare.svelte';
  import Collections from './routes/Collections.svelte';
  import CollectionView from './routes/CollectionView.svelte';
  import Audit from './routes/Audit.svelte';
  import Settings from './routes/Settings.svelte';
  import Certificates from './routes/Certificates.svelte';
  import CertView from './routes/CertView.svelte';

  setUnauthorizedHandler(() => {
    if (session.me) setMe(null);
  });

  onMount(async () => {
    await loadMe();
    if (session.me && !session.me.principal.setup_only) await loadProjects().catch(toastError);
  });

  // The URL names the project (/p/<name>/...); short links to project pages get the current one.
  $effect(() => {
    if (!session.me || !projects.loaded) return;
    if (route.project && route.project !== projects.current && projects.list.some((x) => x.name === route.project)) {
      setProject(route.project);
    } else if (!route.project && isProjectPath(route.path) && projects.current) {
      navigate(href(route.path) + route.search, true);
    }
  });

  // Environments belong to the current project.
  $effect(() => {
    const name = projects.current;
    if (session.me && name) loadEnvs().catch(toastError);
    else envs.list = [];
  });
  const missingProject = $derived(projects.loaded && !!route.project && !projects.list.some((x) => x.name === route.project));

  $effect(() => {
    document.documentElement.dataset.theme = ui.theme;
  });

  // What is turned off is left out of the menus.
  $effect(() => {
    if (session.me && !session.me.principal.setup_only) loadFeatures().catch(toastError);
  });

  // License banner: checked at sign-in and every 5 minutes. Nothing is shown
  // without a license; only problems and the last 30 days are.
  $effect(() => {
    if (!session.me || session.me.principal.setup_only) {
      setLicense(null);
      return;
    }
    loadLicense();
    const t = setInterval(loadLicense, 5 * 60 * 1000);
    // Admins also follow the trust stream (it needs read on "trust"), so a
    // license change shows at once. EventSource resumes with Last-Event-ID.
    let es: EventSource | null = null;
    if (can('admin')) {
      es = new EventSource('/v1/trust/events');
      es.addEventListener('license.state', () => loadLicense());
      es.addEventListener('reload', () => loadLicense());
    }
    return () => {
      clearInterval(t);
      es?.close();
    };
  });
  const licBanner = $derived.by(() => {
    const l = license.status;
    if (!l) return null;
    if (l.clock_skew) return { kind: 'warn', text: 'The system clock is behind the latest time CECI has seen; the license is evaluated at that time. ' + license.message };
    switch (l.state) {
      case 'grace':
      case 'expired':
        return { kind: 'err', text: license.message };
      case 'not_yet_valid':
        return { kind: 'info', text: license.message };
      case 'active':
        return l.days_left < 30 ? { kind: 'warn', text: license.message } : null;
      case 'unlicensed':
        return l.reason ? { kind: 'warn', text: license.message } : null;
    }
    return null;
  });

  async function logout() {
    try {
      await api.post('/v1/auth/logout');
    } catch {}
    setMe(null);
    navigate('/');
  }

  async function onLogin() {
    if (session.me?.principal.setup_only) return; // first: set up two-factor sign-in
    await loadProjects().catch(toastError);
  }

  function onkey(e: KeyboardEvent) {
    if (session.me && shortcut(e, 'k')) {
      e.preventDefault();
      ui.paletteOpen = !ui.paletteOpen;
    } else if (e.key === 'Escape' && menuOpen) {
      menuOpen = false;
      menuBtn?.focus();
    }
  }

  const projectNav = $derived([
    { href: '/overview', label: 'Overview', icon: 'home' },
    { href: '/configs', label: 'Config files', icon: 'file' },
    { href: '/compare', label: 'Compare', icon: 'columns' },
    { href: '/collections', label: 'Key-value data', icon: 'db' },
    { href: '/approvals', label: 'Approvals', icon: 'check' },
    { href: '/signing', label: 'Code signing', icon: 'key', show: featureOn('code_signing') },
    { href: '/fleet', label: 'Fleet', icon: 'server', show: featureOn('fleet') },
  ]);
  const globalNav = $derived([
    { href: '/certificates', label: 'Certificates', icon: 'cert', show: true },
    { href: '/audit', label: 'Audit log', icon: 'list', show: can('audit') },
    { href: '/settings', label: 'Settings', icon: 'cog', show: true },
  ]);

  function active(h: string) {
    return h === '/' ? route.path === '/' : route.path.startsWith(h);
  }
  const inProject = $derived(!!route.project);

  // On phones the menu is a drawer; going anywhere closes it.
  let menuOpen = $state(false);
  let menuBtn = $state<HTMLButtonElement>();
  $effect(() => {
    void [route.path, route.project];
    menuOpen = false;
  });

  $effect(() => {
    document.title = [...pageTitle(route.path), 'CECI'].filter(Boolean).join(' · ');
  });
  function pageTitle(path: string): string[] {
    if (!session.me || path === '/') return [];
    const one = match('/:kind/:env/:name', path) ?? match('/certificates/:name', path);
    const nav = [...projectNav, ...globalNav].find((n) => path === n.href || path.startsWith(n.href + '/'));
    return [one?.name ?? '', one?.env ?? '', one ? '' : (nav?.label ?? ''), route.project ? projectTitle(route.project) : ''];
  }

  const tint = $derived(ui.activeEnv ? envByName(ui.activeEnv) : undefined);
  const p = $derived(route.path);
</script>

<svelte:window onkeydown={onkey} />

{#if !session.loaded}
  <div class="boot faint">Loading…</div>
{:else if !session.me}
  <Login onlogin={onLogin} />
{:else if session.me.principal.setup_only}
  <div class="setup-2fa">
    <div class="card" style="width:min(460px,100%)">
      <p class="faint small">Signed in as <b>{session.me.principal.name}</b>. This CECI requires two-factor sign-in: set it up to continue.</p>
      <TwoFactor ondone={async () => { await loadMe(); await onLogin(); }} />
      <button class="btn ghost sm" style="margin-top:10px" onclick={logout}>Sign out</button>
    </div>
  </div>
{:else}
  <div class="shell">
    <header class="topbar">
      <button class="btn ghost icon" bind:this={menuBtn} onclick={() => (menuOpen = !menuOpen)} aria-label="Menu" aria-expanded={menuOpen}><Icon name="list" size={18} /></button>
      <a class="grow ellipsis" href={projects.current && inProject ? href('/overview', projects.current) : '/'} use:link>{inProject ? (currentProject()?.title ?? 'CECI') : 'CECI'}</a>
      <button class="btn ghost icon" onclick={() => (ui.paletteOpen = true)} aria-label="Search"><Icon name="search" size={17} /></button>
    </header>
    <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
    {#if menuOpen}<div class="shade" onclick={() => (menuOpen = false)}></div>{/if}
    <aside class="side" class:open={menuOpen}>
      <a class="brand" href="/" use:link>
        <img src="/favicon.svg" alt="" width="26" height="26" />
        <span>CECI</span>
      </a>
      <button class="search-btn" onclick={() => { menuOpen = false; ui.paletteOpen = true; }}>
        <Icon name="search" size={14} /> <span class="grow">Search…</span> <kbd>{keyLabel('K')}</kbd>
      </button>
      <nav>
        <a href="/" use:link class:on={route.path === '/'}><Icon name="grid" /> <span class="grow">All projects</span></a>
      </nav>
      <div class="section-label">Project</div>
      <ProjectSwitcher />
      {#if projects.current}
        <nav>
          {#each projectNav.filter((n) => n.show !== false) as n}
            <a href={href(n.href, projects.current)} use:link aria-current={inProject && active(n.href) ? 'page' : undefined} class:on={inProject && active(n.href)}><Icon name={n.icon} /> <span class="grow">{n.label}</span></a>
          {/each}
        </nav>
      {/if}
      <div class="section-label">Shared by all projects</div>
      <nav>
        {#each globalNav.filter((n) => n.show) as n}
          <a href={n.href} use:link aria-current={active(n.href) ? 'page' : undefined} class:on={active(n.href)}><Icon name={n.icon} /> <span class="grow">{n.label}</span></a>
        {/each}
      </nav>
      <div class="side-foot">
        <div class="who">
          <Icon name="user" size={14} />
          <span class="grow ellipsis">{session.me.principal.display_name || session.me.principal.name}</span>
        </div>
        <button class="btn ghost icon sm" onclick={toggleTheme} title="Toggle theme" aria-label="Toggle theme"><Icon name={ui.theme === 'dark' ? 'sun' : 'moon'} size={15} /></button>
        <button class="btn ghost icon sm" onclick={logout} title="Sign out" aria-label="Sign out"><Icon name="logout" size={15} /></button>
      </div>
    </aside>

    <main class="main" style={tint ? `--tint:${tint.color || 'var(--accent)'}` : ''} class:tinted={!!tint}>
      {#if licBanner}
        <div class="licbar {licBanner.kind}" role="status">
          <Icon name="alert" size={14} />
          <span class="grow">{licBanner.text}</span>
          {#if can('admin')}<a href="/settings/license" use:link>License settings</a>{/if}
        </div>
      {/if}
      {#if tint}
        <div class="envbar">
          <span class="dot" style="background:var(--tint)"></span>
          Working in <b>{currentProject()?.title ?? projects.current}</b> › <b>{tint.name}</b>
          {#if tint.protected}<span class="badge err"><Icon name="lock" size={11} /> protected: changes need a reason</span>{/if}
        </div>
      {/if}
      {#key route.project + p}
        {#if missingProject}
          <div class="page"><div class="empty"><div class="big">There is no project called “{route.project}”</div><a href="/" use:link>See all projects</a></div></div>
        {:else if route.project && projects.current !== route.project}
          <div class="page faint">Loading…</div>
        {:else if match('/', p)}
          <Dashboard />
        {:else if match('/overview', p)}
          <ProjectHome />
        {:else if match('/configs/:env/:name', p)}
          {@const m = match('/configs/:env/:name', p)!}
          <ConfigEdit env={m.env} name={m.name} />
        {:else if match('/configs', p)}
          <Configs />
        {:else if match('/approvals', p)}
          <Approvals />
        {:else if match('/signing', p)}
          <Signing />
        {:else if match('/fleet', p)}
          <Fleet />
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
        {:else if match('/certificates/:name', p)}
          <CertView name={match('/certificates/:name', p)!.name} />
        {:else if match('/certificates', p)}
          <Certificates />
        {:else}
          <div class="page"><div class="empty"><div class="big">Page not found</div><a href="/" use:link>Back to the dashboard</a></div></div>
        {/if}
      {/key}
    </main>
  </div>
  <CommandPalette onlogout={logout} />
  {#if ui.newProjectOpen}<NewProject onclose={() => (ui.newProjectOpen = false)} />{/if}
{/if}

<Dialog />
<Toasts />

<style>
  .setup-2fa { min-height: 100vh; display: grid; place-items: center; padding: 20px; }
  .boot { height: 100vh; display: grid; place-items: center; }
  .shell { display: grid; grid-template-columns: 228px minmax(0, 1fr); min-height: 100vh; }
  .side {
    position: sticky; top: 0; height: 100vh; display: flex; flex-direction: column; gap: 6px;
    padding: 14px 10px; background: var(--bg-2); border-right: 1px solid var(--line);
    overflow-y: auto;
  }
  .brand { display: flex; align-items: center; gap: 10px; padding: 4px 8px 10px; color: var(--text); font-weight: 700; letter-spacing: 0.06em; }
  .brand:hover { text-decoration: none; }
  .search-btn {
    display: flex; align-items: center; gap: 8px; height: 32px; padding: 0 8px; margin-bottom: 8px;
    border: 1px solid var(--line); border-radius: var(--radius); background: var(--bg); color: var(--text-3); cursor: pointer; font-size: 13px; text-align: left; flex: none;
  }
  .topbar { display: none; }
  nav { display: flex; flex-direction: column; gap: 2px; }
  nav a { display: flex; align-items: center; gap: 10px; padding: 7px 10px; border-radius: 7px; color: var(--text-2); font-size: 13.5px; }
  nav a:hover { background: var(--bg-hover); color: var(--text); text-decoration: none; }
  nav a.on { background: color-mix(in srgb, var(--accent) 16%, transparent); color: var(--text); }
  nav a.on :global(svg) { color: var(--accent-2); }
  .section-label { margin: 12px 10px 2px; font-size: 10.5px; font-weight: 600; letter-spacing: 0.08em; text-transform: uppercase; color: var(--text-3); }
  .side-foot { margin-top: auto; display: flex; align-items: center; gap: 2px; padding: 8px 4px 0; border-top: 1px solid var(--line); }
  .who { display: flex; align-items: center; gap: 8px; flex: 1; min-width: 0; color: var(--text-2); font-size: 13px; padding-left: 4px; }
  .main { min-width: 0; }
  .main.tinted { box-shadow: inset 0 3px 0 var(--tint); }
  .envbar {
    display: flex; align-items: center; gap: 8px; padding: 8px 28px; font-size: 12.5px; color: var(--text-2);
    background: color-mix(in srgb, var(--tint) 9%, transparent); border-bottom: 1px solid var(--line);
  }
  .licbar { display: flex; align-items: center; gap: 8px; padding: 8px 28px; font-size: 12.5px; border-bottom: 1px solid var(--line); }
  .licbar.warn { background: color-mix(in srgb, var(--warn) 12%, transparent); }
  .licbar.err { background: color-mix(in srgb, var(--err) 12%, transparent); }
  .licbar.info { background: color-mix(in srgb, var(--info) 12%, transparent); }
  .licbar .grow { flex: 1; }
  @media (max-width: 820px) {
    .shell { grid-template-columns: minmax(0, 1fr); grid-template-rows: auto 1fr; }
    .topbar {
      position: sticky; top: 0; z-index: 30; display: flex; align-items: center; gap: 6px; height: 48px; padding: 0 8px;
      background: var(--bg-2); border-bottom: 1px solid var(--line);
    }
    .topbar a { color: var(--text); font-weight: 650; }
    .topbar .btn { width: 40px; height: 40px; }
    .shade { position: fixed; inset: 0; z-index: 44; background: rgba(5, 7, 12, 0.5); }
    .side {
      position: fixed; inset: 0 auto 0 0; z-index: 45; width: min(290px, 84vw); height: 100dvh;
      visibility: hidden; transform: translateX(-100%); transition: transform 0.18s ease-out, visibility 0.18s;
    }
    .side.open { visibility: visible; transform: none; box-shadow: var(--shadow); }
    .side nav a { padding: 10px; }
    .envbar, .licbar { padding: 8px 14px; flex-wrap: wrap; }
  }
  @media (prefers-reduced-motion: reduce) {
    .side { transition: none; }
  }
</style>
