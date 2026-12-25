<script lang="ts">
  import { api, type Cert, type Collection, type ConfigFile } from '../api';
  import { navigate } from '../router.svelte';
  import { can, projects, projectTitle, setProject, toggleTheme, ui } from '../state.svelte';
  import Icon from './Icon.svelte';

  type Cmd = { id: string; label: string; hint?: string; icon: string; run: () => void };

  let { onlogout }: { onlogout: () => void } = $props();
  let text = $state('');
  let sel = $state(0);
  let configs = $state<ConfigFile[]>([]);
  let colls = $state<Collection[]>([]);
  let certs = $state<Cert[]>([]);
  // Focus synchronously on mount so keys typed right after Ctrl+K are not lost.
  const autofocus = (node: HTMLInputElement) => node.focus();

  $effect(() => {
    if (ui.paletteOpen) {
      text = '';
      sel = 0;
      api.get<ConfigFile[]>('/v1/configs', { allProjects: true }).then((c) => (configs = c)).catch(() => {});
      api.get<Collection[]>('/v1/collections', { allProjects: true }).then((c) => (colls = c)).catch(() => {});
      api.get<Cert[]>('/v1/certs').then((c) => (certs = c.filter((x) => x.source !== 'ca'))).catch(() => {});
    }
  });

  function go(project: string, path: string) {
    setProject(project);
    navigate(`/p/${encodeURIComponent(project)}${path}`);
  }

  const commands = $derived.by(() => {
    const out: Cmd[] = [
      { id: 'nav-dash', label: 'All projects', icon: 'grid', run: () => navigate('/') },
      { id: 'nav-overview', label: 'Project overview', hint: projectTitle(projects.current), icon: 'home', run: () => navigate('/overview') },
      { id: 'nav-configs', label: 'Config files', hint: projectTitle(projects.current), icon: 'file', run: () => navigate('/configs') },
      { id: 'nav-compare', label: 'Compare configs side by side', hint: projectTitle(projects.current), icon: 'columns', run: () => navigate('/compare') },
      { id: 'nav-colls', label: 'Key-value data', hint: projectTitle(projects.current), icon: 'db', run: () => navigate('/collections') },
      { id: 'nav-certs', label: 'Certificates', icon: 'cert', run: () => navigate('/certificates') },
    ];
    if (can('audit')) out.push({ id: 'nav-audit', label: 'Audit log', icon: 'list', run: () => navigate('/audit') });
    out.push({ id: 'nav-settings', label: 'Settings', icon: 'cog', run: () => navigate('/settings') });
    for (const p of projects.list) {
      out.push({ id: `proj-${p.name}`, label: p.title, hint: 'project', icon: 'grid', run: () => { setProject(p.name); navigate(`/p/${encodeURIComponent(p.name)}/overview`); } });
    }
    if (can('admin')) {
      out.push({ id: 'proj-new', label: 'New project…', icon: 'plus', run: () => (ui.newProjectOpen = true) });
      out.push({ id: 'proj-connect', label: 'Connect an app…', hint: projectTitle(projects.current), icon: 'plug', run: () => navigate('/overview?connect') });
      out.push({ id: 'nav-access', label: 'Create service token…', icon: 'key', run: () => navigate('/settings/access') });
      out.push({ id: 'nav-envs', label: 'Manage environments', icon: 'shield', run: () => navigate('/settings/environments') });
      out.push({ id: 'cert-issue', label: 'Issue certificate…', icon: 'cert', run: () => navigate('/certificates?issue') });
      out.push({ id: 'cert-import', label: 'Import certificate…', icon: 'upload', run: () => navigate('/certificates?import') });
      out.push({ id: 'cert-enroll', label: 'Enroll a service (mTLS)…', icon: 'terminal', run: () => navigate('/certificates?enroll') });
      out.push({ id: 'nav-notify', label: 'Expiry notifications', icon: 'bell', run: () => navigate('/settings/notifications') });
    }
    const names = new Set<string>();
    for (const c of configs) {
      out.push({ id: `cfg-${c.project}-${c.env}-${c.name}`, label: `${c.name}`, hint: `config · ${projectTitle(c.project)} › ${c.env}`, icon: 'file', run: () => go(c.project, `/configs/${c.env}/${encodeURIComponent(c.name)}`) });
      if (c.project === projects.current) names.add(c.name);
    }
    for (const n of names) {
      out.push({ id: `cmp-${n}`, label: `Compare ${n}`, hint: 'all environments', icon: 'columns', run: () => navigate(`/compare?name=${encodeURIComponent(n)}`) });
    }
    for (const c of colls) {
      out.push({ id: `col-${c.project}-${c.env}-${c.name}`, label: c.name, hint: `collection · ${projectTitle(c.project)} › ${c.env}`, icon: 'db', run: () => go(c.project, `/collections/${c.env}/${encodeURIComponent(c.name)}`) });
    }
    for (const c of certs) {
      out.push({ id: `cert-${c.id}`, label: c.name, hint: `certificate · ${c.status === 'ok' ? 'valid' : c.status}`, icon: 'cert', run: () => navigate(`/certificates/${encodeURIComponent(c.name)}`) });
    }
    out.push({ id: 'theme', label: `Switch to ${ui.theme === 'dark' ? 'light' : 'dark'} theme`, icon: ui.theme === 'dark' ? 'sun' : 'moon', run: toggleTheme });
    out.push({ id: 'logout', label: 'Sign out', icon: 'logout', run: onlogout });
    return out;
  });

  const filtered = $derived.by(() => {
    const terms = text.toLowerCase().split(/\s+/).filter(Boolean);
    if (!terms.length) return commands.slice(0, 40);
    // Rank: label prefix > label substring > hint match.
    const score = (c: Cmd) => {
      const label = c.label.toLowerCase();
      const hint = (c.hint ?? '').toLowerCase();
      let s = 0;
      for (const t of terms) {
        if (label.startsWith(t)) s += 3;
        else if (label.includes(t)) s += 2;
        else if (hint.includes(t)) s += 1;
        else return -1;
      }
      return s;
    };
    return commands
      .map((c, i) => ({ c, i, s: score(c) }))
      .filter((x) => x.s >= 0)
      .sort((a, b) => b.s - a.s || a.i - b.i)
      .map((x) => x.c)
      .slice(0, 40);
  });

  $effect(() => {
    if (sel >= filtered.length) sel = Math.max(0, filtered.length - 1);
  });

  function run(c: Cmd | undefined) {
    if (!c) return;
    ui.paletteOpen = false;
    c.run();
  }

  function onkey(e: KeyboardEvent) {
    if (e.key === 'ArrowDown') { sel = Math.min(sel + 1, filtered.length - 1); e.preventDefault(); }
    else if (e.key === 'ArrowUp') { sel = Math.max(sel - 1, 0); e.preventDefault(); }
    else if (e.key === 'Enter') { run(filtered[sel]); e.preventDefault(); }
    else if (e.key === 'Escape') { ui.paletteOpen = false; e.stopPropagation(); } // a dialog below stays open
  }
</script>

{#if ui.paletteOpen}
  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
  <div class="backdrop" onclick={(e) => e.target === e.currentTarget && (ui.paletteOpen = false)}>
    <div class="palette" role="dialog" aria-label="Command palette">
      <div class="search">
        <Icon name="search" />
        <input use:autofocus bind:value={text} onkeydown={onkey} aria-label="Search" placeholder="Jump to a config, collection or action…" />
        <kbd>esc</kbd>
      </div>
      <div class="list">
        {#each filtered as c, i (c.id)}
          <button class="item" class:on={i === sel} onmouseenter={() => (sel = i)} onclick={() => run(c)}>
            <Icon name={c.icon} />
            <span class="grow ellipsis">{c.label}</span>
            {#if c.hint}<span class="faint small">{c.hint}</span>{/if}
          </button>
        {:else}
          <div class="faint" style="padding:14px">No matches</div>
        {/each}
      </div>
    </div>
  </div>
{/if}

<style>
  .backdrop { position: fixed; inset: 0; background: rgba(5, 7, 12, 0.5); z-index: 70; display: flex; justify-content: center; padding-top: 12vh; animation: fade-in .1s; }
  .palette { width: min(620px, 94vw); background: var(--bg-2); border: 1px solid var(--line); border-radius: 14px; box-shadow: var(--shadow); overflow: hidden; align-self: flex-start; }
  .search { display: flex; align-items: center; gap: 10px; padding: 12px 14px; border-bottom: 1px solid var(--line); color: var(--text-3); }
  .search input { flex: 1; background: transparent; border: 0; outline: none; color: var(--text); font: inherit; font-size: 15px; }
  .list { max-height: 50vh; overflow: auto; padding: 6px; }
  .item { display: flex; align-items: center; gap: 10px; width: 100%; text-align: left; padding: 8px 10px; border: 0; background: transparent; border-radius: 8px; cursor: pointer; color: var(--text-2); }
  .item.on { background: var(--bg-hover); color: var(--text); }
</style>
