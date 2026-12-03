import { clear, h, setText } from '../lib/dom';
import { requestToolHelp } from '../tools/docs/navigation';
import { DEFAULT_TOOL, TOOLS } from './registry';
import { navigate, routeHref, startRouter } from './router';
import { installShortcuts } from './shortcuts';
import type { Teardown, ToolDefinition, ToolId } from './types';

const APP_NAME = 'Cyber-Net Toolbox';

export function startApp(root: HTMLElement): void {
  const navLinks = new Map<ToolId, HTMLAnchorElement>();

  const nav = h('nav', { attrs: { class: 'nav', 'aria-label': 'Outils' } },
    h('ol', { attrs: { class: 'nav-list' } },
      TOOLS.map((tool, index) => {
        const link = h('a', { attrs: { class: 'nav-link', href: routeHref(tool.id) } },
          h('kbd', { attrs: { class: 'nav-key', 'aria-hidden': 'true' } }, index + 1),
          h('span', null, tool.navLabel),
        );
        navLinks.set(tool.id, link);
        return h('li', null, link);
      }),
    ),
  );

  const title = h('h1', { attrs: { class: 'tool-title', tabindex: -1 } });
  const summary = h('p', { attrs: { class: 'tool-summary' } });
  const body = h('div', { attrs: { class: 'tool-body' } });
  // Aide contextuelle : un seul bouton dans l'en-tête commun, pour les 5 outils.
  const helpButton = h('button', { attrs: { type: 'button', class: 'btn help-button', hidden: true } }, 'Aide sur cet outil');
  const main = h('main', { attrs: { class: 'content', id: 'content' } },
    h('header', { attrs: { class: 'tool-header' } },
      h('div', { attrs: { class: 'tool-heading' } }, title, summary),
      helpButton,
    ),
    body,
  );
  let helpTarget: Exclude<ToolId, 'docs'> | null = null;
  helpButton.addEventListener('click', () => {
    if (helpTarget) requestToolHelp(helpTarget);
  });

  const sidebar = h('aside', { attrs: { class: 'sidebar' } },
    h('div', { attrs: { class: 'brand' } },
      h('span', { attrs: { class: 'brand-mark', 'aria-hidden': 'true' } }, '>_'),
      h('span', { attrs: { class: 'brand-name' } }, APP_NAME),
    ),
    nav,
    h('div', { attrs: { class: 'sidebar-footer' } },
      h('p', { attrs: { class: 'privacy-badge' } },
        h('span', { attrs: { class: 'dot', 'aria-hidden': 'true' } }),
        'Traitement 100 % local',
      ),
      h('p', { attrs: { class: 'muted small' } }, 'CSP : connect-src \'none\'. Aucune donnée ne quitte ce navigateur.'),
      h('dl', { attrs: { class: 'keys small' } },
        h('dt', null, h('kbd', null, '1'), '–', h('kbd', null, String(TOOLS.length))), h('dd', null, 'changer d\'outil'),
        h('dt', null, h('kbd', null, '?')), h('dd', null, 'documentation'),
        h('dt', null, h('kbd', null, '/')), h('dd', null, 'aller au premier champ'),
        h('dt', null, h('kbd', null, 'Échap')), h('dd', null, 'quitter le champ'),
      ),
    ),
  );

  clear(root);
  root.append(h('div', { attrs: { class: 'app' } }, sidebar, main));

  let teardown: Teardown | void;
  let current: ToolDefinition | null = null;

  const show = (id: ToolId): void => {
    const tool = TOOLS.find((t) => t.id === id) ?? DEFAULT_TOOL;
    if (tool === current) return;
    const isFirstRender = current === null;

    if (teardown) teardown();
    clear(body);
    setText(title, tool.title);
    setText(summary, tool.summary);
    document.title = `${tool.navLabel} · ${APP_NAME}`;
    helpTarget = tool.id === 'docs' ? null : tool.id;
    helpButton.hidden = helpTarget === null;
    helpButton.setAttribute('aria-label', `Aide sur l'outil ${tool.navLabel}`);
    for (const [linkId, link] of navLinks) {
      if (linkId === tool.id) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
    }
    teardown = tool.mount(body);
    current = tool;
    // Accessibilité : après une navigation utilisateur, le focus suit le contenu.
    if (!isFirstRender) title.focus();
  };

  startRouter(TOOLS.map((t) => t.id), DEFAULT_TOOL.id, show);

  installShortcuts({
    toolCount: TOOLS.length,
    onTool: (index) => {
      const tool = TOOLS[index];
      if (tool) navigate(tool.id);
    },
    onFocusInput: () => {
      body.querySelector<HTMLElement>('input, textarea, select')?.focus();
    },
    onHelp: () => navigate('docs'),
  });
}
