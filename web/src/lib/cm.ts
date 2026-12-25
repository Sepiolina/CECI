// CodeMirror is loaded lazily so the first page load stays small.

export type EditorHandle = { get: () => string; set: (s: string) => void; destroy: () => void; focus: () => void };

async function language(format: string) {
  const { StreamLanguage } = await import('@codemirror/language');
  switch (format) {
    case 'json':
      return (await import('@codemirror/lang-json')).json();
    case 'yaml':
      return (await import('@codemirror/lang-yaml')).yaml();
    case 'toml':
      return StreamLanguage.define((await import('@codemirror/legacy-modes/mode/toml')).toml);
    case 'dotenv':
      return StreamLanguage.define((await import('@codemirror/legacy-modes/mode/properties')).properties);
    default:
      return [];
  }
}

async function base(dark: boolean) {
  const [{ basicSetup }, { EditorView }, { Prec }, { oneDark }] = await Promise.all([
    import('codemirror'),
    import('@codemirror/view'),
    import('@codemirror/state'),
    import('@codemirror/theme-one-dark'),
  ]);
  const theme = EditorView.theme({
    '&': { height: '100%', fontSize: '13px' },
    '.cm-scroller': { fontFamily: 'var(--mono)' },
  });
  // The app's own background instead of the theme's, so the editor looks like the other fields.
  const ground = EditorView.theme(
    {
      '&': { backgroundColor: 'var(--bg)' },
      '.cm-gutters': { backgroundColor: 'var(--bg)', color: 'var(--text-3)', borderRight: '1px solid var(--line)' },
    },
    { dark },
  );
  return [basicSetup, theme, Prec.highest(ground), EditorView.contentAttributes.of({ 'aria-label': 'File content' }), dark ? oneDark : []];
}

export async function createEditor(
  parent: HTMLElement,
  opts: { doc: string; format: string; dark: boolean; readOnly?: boolean; onChange?: (s: string) => void },
): Promise<EditorHandle> {
  const [{ EditorView }, { EditorState }] = await Promise.all([import('@codemirror/view'), import('@codemirror/state')]);
  const exts = [
    ...(await base(opts.dark)),
    await language(opts.format),
    EditorView.updateListener.of((u) => {
      if (u.docChanged) opts.onChange?.(u.state.doc.toString());
    }),
    EditorState.readOnly.of(!!opts.readOnly),
  ];
  const view = new EditorView({ parent, state: EditorState.create({ doc: opts.doc, extensions: exts }) });
  return {
    get: () => view.state.doc.toString(),
    set: (s) => view.dispatch({ changes: { from: 0, to: view.state.doc.length, insert: s } }),
    destroy: () => view.destroy(),
    focus: () => view.focus(),
  };
}

export async function createMerge(
  parent: HTMLElement,
  opts: { a: string; b: string; format: string; dark: boolean },
): Promise<{ destroy: () => void }> {
  const [{ MergeView }, { EditorState }] = await Promise.all([import('@codemirror/merge'), import('@codemirror/state')]);
  const exts = [...(await base(opts.dark)), await language(opts.format), EditorState.readOnly.of(true)];
  const mv = new MergeView({
    parent,
    a: { doc: opts.a, extensions: exts },
    b: { doc: opts.b, extensions: exts },
    collapseUnchanged: { margin: 3, minSize: 6 },
    gutter: true,
  });
  return { destroy: () => mv.destroy() };
}
