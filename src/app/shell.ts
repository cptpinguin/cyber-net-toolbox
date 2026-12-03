/**
 * Mise en page de l'application : barre latérale rétractable, barre
 * supérieure, et espace de travail à un ou deux panneaux (Split View).
 *
 * La logique d'état (qui affiche quoi, ratio, échanges) est pure et testée
 * dans layout.ts ; ce module ne fait qu'appliquer cet état au DOM, via h().
 * Aucun attribut style : la largeur des panneaux passe par data-ratio et des
 * règles CSS précalculées (compatibilité CSP style-src 'self').
 */
import type { DocumentedTool } from '../data/model';
import { clear, h, setText } from '../lib/dom';
import { queueToolHelp } from '../tools/docs/navigation';
import {
  RATIO_MAX, RATIO_MIN, closePane, defaultCompanion, openIn, openLeft, otherSide, parseSidebar, parseSplit,
  placeDocs, placeHelp, planPanes, ratioFromKey, ratioFromPointer, safeRead, safeWrite, serializeSplit, setRatio,
  swapPanes, toggleSplit, type KeyValueStore, type PaneSide, type SidebarState, type Workspace,
} from './layout';
import { CATEGORIES, DEFAULT_TOOL, TOOLS } from './registry';
import { navigate, replaceRoute, routeHref, startRouter } from './router';
import { TOP_ROW_LABELS, installShortcuts, shortcutLabel } from './shortcuts';
import type { Teardown, ToolDefinition, ToolId } from './types';

const APP_NAME = 'Cyber-Net Toolbox';
const DOCS: ToolId = 'docs';
const TOOL_IDS: readonly ToolId[] = TOOLS.map((t) => t.id);
const KEY_SIDEBAR = 'cnt.sidebar';
const KEY_SPLIT = 'cnt.split';
const SIDE_LABEL: Readonly<Record<PaneSide, string>> = { left: 'gauche', right: 'droit' };

const toolById = (id: ToolId): ToolDefinition => TOOLS.find((t) => t.id === id) ?? DEFAULT_TOOL;

function sessionStore(): KeyValueStore | null {
  try {
    return window.sessionStorage;
  } catch {
    return null;
  }
}

/* ------------------------------------------------------------------ */
/* Panneau : un outil monté avec son en-tête                            */
/* ------------------------------------------------------------------ */

interface PaneCallbacks {
  readonly onSelect: (pane: Pane, id: ToolId) => void;
  readonly onClose: (pane: Pane) => void;
  readonly onHelp: (pane: Pane) => void;
  readonly onActivate: (pane: Pane) => void;
}

interface Pane {
  readonly element: HTMLElement;
  readonly body: HTMLElement;
  readonly select: HTMLSelectElement;
  tool: ToolDefinition | null;
  mount(tool: ToolDefinition): void;
  unmount(): void;
  update(side: PaneSide, split: boolean): void;
  focusTitle(): void;
}

function createPane(key: 'a' | 'b', cb: PaneCallbacks): Pane {
  const titleId = `pane-${key}-title`;
  const selectId = `pane-${key}-select`;

  const sideLabel = h('label', { attrs: { for: selectId, class: 'pane-side' } });
  const select = h('select', { attrs: { id: selectId, class: 'input pane-select' } },
    CATEGORIES.map((category) => h('optgroup', { attrs: { label: category.label } },
      TOOLS.filter((t) => t.category === category.id).map((t) => h('option', { attrs: { value: t.id } }, t.navLabel)),
    )),
  );
  const close = h('button', { attrs: { type: 'button', class: 'btn pane-close' } }, '×');
  const bar = h('div', { attrs: { class: 'pane-bar', hidden: true } }, sideLabel, select, close);

  const title = h('h1', { attrs: { class: 'tool-title', id: titleId, tabindex: -1 } });
  const summary = h('p', { attrs: { class: 'tool-summary' } });
  const helpButton = h('button', { attrs: { type: 'button', class: 'btn help-button', hidden: true } }, 'Aide sur cet outil');
  const body = h('div', { attrs: { class: 'tool-body' } });
  const element = h('section', { attrs: { class: 'pane', id: `pane-${key}`, 'aria-labelledby': titleId } },
    bar,
    h('div', { attrs: { class: 'pane-content' } },
      h('header', { attrs: { class: 'tool-header' } },
        h('div', { attrs: { class: 'tool-heading' } }, title, summary),
        helpButton,
      ),
      body,
    ),
  );

  let teardown: Teardown | void;
  const pane: Pane = {
    element,
    body,
    select,
    tool: null,
    mount(tool) {
      if (teardown) teardown();
      teardown = undefined;
      clear(body);
      setText(title, tool.title);
      setText(summary, tool.summary);
      select.value = tool.id;
      helpButton.hidden = tool.id === DOCS;
      element.dataset['tool'] = tool.id;
      pane.tool = tool;
      element.scrollTop = 0;
      teardown = tool.mount(body);
    },
    unmount() {
      if (teardown) teardown();
      teardown = undefined;
      clear(body);
      pane.tool = null;
      delete element.dataset['tool'];
    },
    update(side, split) {
      bar.hidden = !split;
      element.dataset['side'] = side;
      setText(sideLabel, `Panneau ${SIDE_LABEL[side]}`);
      close.setAttribute('aria-label', `Fermer le panneau ${SIDE_LABEL[side]}`);
      close.title = `Fermer le panneau ${SIDE_LABEL[side]} : l'autre outil reste affiché seul`;
      if (pane.tool) {
        select.value = pane.tool.id;
        const target = split ? ` (s'ouvre dans le panneau ${SIDE_LABEL[otherSide(side)]})` : '';
        helpButton.setAttribute('aria-label', `Aide sur l'outil ${pane.tool.navLabel}${target}`);
        helpButton.title = split ? `Ouvre le mode d'emploi dans le panneau ${SIDE_LABEL[otherSide(side)]}` : 'Ouvre le mode d\'emploi de cet outil';
      }
    },
    focusTitle() {
      title.focus({ preventScroll: true });
    },
  };

  select.addEventListener('change', () => {
    const id = TOOL_IDS.find((candidate) => candidate === select.value);
    if (id) cb.onSelect(pane, id);
  });
  close.addEventListener('click', () => cb.onClose(pane));
  helpButton.addEventListener('click', () => cb.onHelp(pane));
  element.addEventListener('focusin', () => cb.onActivate(pane));
  element.addEventListener('pointerdown', () => cb.onActivate(pane));
  return pane;
}

/* ------------------------------------------------------------------ */
/* Application                                                         */
/* ------------------------------------------------------------------ */

export function startApp(root: HTMLElement): void {
  const store = sessionStore();
  let sidebarState: SidebarState = parseSidebar(safeRead(store, KEY_SIDEBAR));
  let ws: Workspace<ToolId> | null = null;
  let activeSide: PaneSide = 'left';

  /* --- Barre latérale --- */
  const navLinks = new Map<ToolId, HTMLAnchorElement>();
  const nav = h('nav', { attrs: { class: 'nav', id: 'sidebar-nav', 'aria-label': 'Outils' } },
    CATEGORIES.map((category) => {
      const headingId = `nav-cat-${category.id}`;
      return h('div', { attrs: { class: 'nav-group' } },
        h('p', { attrs: { class: 'nav-group-title', id: headingId } }, category.label),
        h('ol', { attrs: { class: 'nav-list', 'aria-labelledby': headingId } },
          TOOLS.filter((t) => t.category === category.id).map((tool) => {
            const keyLabel = shortcutLabel(TOOLS.indexOf(tool));
            const link = h('a', {
              attrs: {
                class: 'nav-link',
                href: routeHref(tool.id),
                'aria-label': tool.navLabel,
                'aria-keyshortcuts': keyLabel,
                title: keyLabel ? `${tool.navLabel} (touche ${keyLabel})` : tool.navLabel,
              },
            },
            h('span', { attrs: { class: 'nav-abbr', 'aria-hidden': 'true' } }, tool.abbr),
            h('span', { attrs: { class: 'nav-label', 'aria-hidden': 'true' } }, tool.navLabel),
            keyLabel ? h('kbd', { attrs: { class: 'nav-key', 'aria-hidden': 'true' } }, keyLabel) : null,
            );
            navLinks.set(tool.id, link);
            return h('li', null, link);
          }),
        ),
      );
    }),
  );

  const sidebarToggle = h('button', { attrs: { type: 'button', class: 'sidebar-toggle', 'aria-controls': 'sidebar' } });
  const sidebar = h('aside', { attrs: { class: 'sidebar', id: 'sidebar' } },
    h('div', { attrs: { class: 'sidebar-head' } },
      h('div', { attrs: { class: 'brand' } },
        h('span', { attrs: { class: 'brand-mark', 'aria-hidden': 'true' } }, '>_'),
        h('span', { attrs: { class: 'brand-name' } }, APP_NAME),
      ),
      sidebarToggle,
    ),
    nav,
    h('div', { attrs: { class: 'sidebar-footer' } },
      h('p', { attrs: { class: 'privacy-badge', title: 'Traitement 100 % local : aucune donnée ne quitte ce navigateur' } },
        h('span', { attrs: { class: 'dot', 'aria-hidden': 'true' } }),
        h('span', { attrs: { class: 'privacy-text' } }, 'Traitement 100 % local'),
      ),
      h('div', { attrs: { class: 'sidebar-details' } },
        h('p', { attrs: { class: 'muted small' } }, 'CSP : connect-src \'none\'. Aucune donnée ne quitte ce navigateur.'),
        h('dl', { attrs: { class: 'keys small' } },
          h('dt', null, h('kbd', null, TOP_ROW_LABELS[0]!), '–', h('kbd', null, shortcutLabel(TOOLS.length - 1) ?? '')),
          h('dd', null, 'changer d\'outil (rangée du haut ; AZERTY : « ) » pour « - »)'),
          h('dt', null, h('kbd', null, 'b')), h('dd', null, 'replier / déplier cette barre'),
          h('dt', null, h('kbd', null, 's')), h('dd', null, 'écran scindé (2 panneaux)'),
          h('dt', null, h('kbd', null, '?')), h('dd', null, 'documentation'),
          h('dt', null, h('kbd', null, '/')), h('dd', null, 'aller au premier champ'),
          h('dt', null, h('kbd', null, 'Échap')), h('dd', null, 'quitter le champ'),
        ),
      ),
    ),
  );

  /* --- Barre supérieure --- */
  const splitToggle = h('button', { attrs: { type: 'button', class: 'btn split-toggle', 'aria-pressed': 'false', 'aria-keyshortcuts': 's' } },
    h('span', { attrs: { class: 'split-icon', 'aria-hidden': 'true' } }, '◧'),
    'Mode Split (2 panneaux)',
    h('kbd', { attrs: { 'aria-hidden': 'true' } }, 's'),
  );
  const swapButton = h('button', { attrs: { type: 'button', class: 'btn', hidden: true, title: 'Échanger les deux panneaux sans perdre leur contenu' } },
    h('span', { attrs: { 'aria-hidden': 'true' } }, '⇄'), 'Inverser gauche / droite');
  const resetButton = h('button', { attrs: { type: 'button', class: 'btn', hidden: true, title: 'Remettre les deux panneaux à la même largeur' } }, '50 / 50');
  const ratioStatus = h('span', { attrs: { class: 'muted small split-ratio', hidden: true, 'aria-live': 'polite' } });
  const topbar = h('header', { attrs: { class: 'topbar' } },
    h('p', { attrs: { class: 'topbar-hint muted small' } }, 'Cible : poste de travail, à côté d\'un terminal. Tout est calculé localement.'),
    h('div', { attrs: { class: 'topbar-actions', role: 'toolbar', 'aria-label': 'Disposition de l\'espace de travail' } },
      ratioStatus, swapButton, resetButton, splitToggle),
  );

  /* --- Espace de travail --- */
  const callbacks: PaneCallbacks = {
    onSelect: (pane, id) => {
      if (!ws) return;
      const side = sideOf(pane);
      if (side === 'left' && id !== ws.right) {
        navigate(id); // entrée d'historique : le routeur appliquera le changement
        return;
      }
      apply(openIn(ws, side, id));
      paneAt(side).select.focus();
    },
    onClose: (pane) => {
      if (!ws) return;
      apply(closePane(ws, sideOf(pane)), { focus: 'left' });
    },
    onHelp: (pane) => {
      if (!ws || !pane.tool || pane.tool.id === DOCS) return;
      queueToolHelp(pane.tool.id as DocumentedTool);
      if (!ws.split) {
        navigate(DOCS);
        return;
      }
      apply(placeHelp(ws, sideOf(pane), DOCS), { remountDocs: true });
    },
    onActivate: (pane) => {
      activeSide = sideOf(pane);
    },
  };

  let left = createPane('a', callbacks);
  let right = createPane('b', callbacks);
  const sideOf = (pane: Pane): PaneSide => (pane === left ? 'left' : 'right');
  const paneAt = (side: PaneSide): Pane => (side === 'left' ? left : right);

  const handle = h('div', {
    attrs: {
      class: 'split-handle', role: 'separator', tabindex: 0, hidden: true,
      'aria-orientation': 'vertical', 'aria-valuemin': RATIO_MIN, 'aria-valuemax': RATIO_MAX,
      'aria-label': 'Largeur du panneau gauche',
      title: 'Glisser pour redimensionner ; flèches au clavier ; double-clic : 50 / 50',
    },
  }, h('span', { attrs: { class: 'split-grip', 'aria-hidden': 'true' } }));

  const workspace = h('div', { attrs: { class: 'workspace', 'data-split': 'false', 'data-ratio': '50' } },
    left.element, handle, right.element);
  const main = h('main', { attrs: { class: 'main', id: 'content' } }, topbar, workspace);
  const app = h('div', { attrs: { class: 'app', 'data-sidebar': sidebarState } }, sidebar, main);

  clear(root);
  root.append(app);

  /* --- Application de l'état --- */

  /** Déplace les panneaux dans le DOM (ordre visuel = ordre de tabulation), sans remontage. */
  const placePanes = (): void => {
    const scroll = new Map([left, right].map((p) => [p, p.element.scrollTop] as const));
    const focused = document.activeElement;
    workspace.replaceChildren(left.element, handle, right.element);
    for (const [pane, top] of scroll) pane.element.scrollTop = top;
    if (focused instanceof HTMLElement && focused.isConnected && document.activeElement !== focused) {
      focused.focus({ preventScroll: true });
    }
  };

  const renderRatio = (state: Workspace<ToolId>): void => {
    workspace.dataset['ratio'] = String(state.ratio);
    handle.setAttribute('aria-valuenow', String(state.ratio));
    handle.setAttribute('aria-valuetext', `Panneau gauche ${state.ratio} %, panneau droit ${100 - state.ratio} %`);
    setText(ratioStatus, `${state.ratio} / ${100 - state.ratio}`);
  };

  interface ApplyOptions {
    readonly focus?: PaneSide;
    /** Remonter la documentation même si elle est déjà affichée (aide contextuelle). */
    readonly remountDocs?: boolean;
    readonly persist?: boolean;
  }

  function apply(next: Workspace<ToolId>, options: ApplyOptions = {}): void {
    const plan = planPanes(
      [left.tool?.id ?? null, right.tool?.id ?? null],
      [next.left, next.split ? next.right : null],
    );
    if (plan.swap) {
      [left, right] = [right, left];
      placePanes();
    }
    if (plan.mountLeft || (options.remountDocs && next.left === DOCS)) left.mount(toolById(next.left));
    if (plan.mountRight || (options.remountDocs && next.split && next.right === DOCS)) right.mount(toolById(next.right));
    if (plan.unmountRight) right.unmount();
    ws = next;

    workspace.dataset['split'] = String(next.split);
    right.element.hidden = !next.split;
    handle.hidden = !next.split;
    handle.setAttribute('aria-controls', left.element.id);
    swapButton.hidden = !next.split;
    resetButton.hidden = !next.split;
    ratioStatus.hidden = !next.split;
    splitToggle.setAttribute('aria-pressed', String(next.split));
    left.update('left', next.split);
    right.update('right', next.split);
    if (!next.split) activeSide = 'left';
    renderRatio(next);

    for (const [id, link] of navLinks) {
      if (id === next.left) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
      if (next.split && id === next.right) link.dataset['open'] = 'right';
      else delete link.dataset['open'];
    }
    const leftTool = toolById(next.left);
    document.title = next.split
      ? `${leftTool.navLabel} | ${toolById(next.right).navLabel} · ${APP_NAME}`
      : `${leftTool.navLabel} · ${APP_NAME}`;

    replaceRoute(next.left);
    if (options.persist !== false) safeWrite(store, KEY_SPLIT, serializeSplit(next));
    if (options.focus) paneAt(options.focus).focusTitle();
  }

  /* --- Barre latérale : repli --- */
  const setSidebar = (state: SidebarState): void => {
    sidebarState = state;
    app.dataset['sidebar'] = state;
    const expanded = state === 'expanded';
    sidebarToggle.setAttribute('aria-expanded', String(expanded));
    sidebarToggle.setAttribute('aria-label', expanded ? 'Replier la barre latérale' : 'Déplier la barre latérale');
    sidebarToggle.title = `${expanded ? 'Replier' : 'Déplier'} la barre latérale (touche b)`;
    setText(sidebarToggle, expanded ? '«' : '»');
    safeWrite(store, KEY_SIDEBAR, state);
  };
  const toggleSidebar = (): void => setSidebar(sidebarState === 'expanded' ? 'collapsed' : 'expanded');
  sidebarToggle.addEventListener('click', toggleSidebar);
  setSidebar(sidebarState);

  /* --- Barre supérieure : mode scindé --- */
  const toggleSplitMode = (): void => {
    if (!ws) return;
    const next = toggleSplit(ws);
    // Le compagnon mémorisé est garanti différent de l'outil de gauche (invariant de layout.ts).
    apply(next.split && next.right === next.left
      ? { ...next, right: defaultCompanion(next.left, DOCS, TOOL_IDS) }
      : next);
  };
  splitToggle.addEventListener('click', toggleSplitMode);
  swapButton.addEventListener('click', () => {
    if (ws) apply(swapPanes(ws));
  });
  resetButton.addEventListener('click', () => {
    if (ws) apply(setRatio(ws, 50));
  });

  /* --- Séparateur redimensionnable (souris, stylet, clavier) --- */
  handle.addEventListener('pointerdown', (event) => {
    if (event.button !== 0) return;
    event.preventDefault();
    handle.setPointerCapture(event.pointerId);
    workspace.dataset['resizing'] = 'true';
  });
  handle.addEventListener('pointermove', (event) => {
    if (!ws || !handle.hasPointerCapture(event.pointerId)) return;
    const rect = workspace.getBoundingClientRect();
    const next = setRatio(ws, ratioFromPointer(event.clientX, rect.left, rect.width));
    if (next !== ws) {
      ws = next;
      renderRatio(next);
    }
  });
  const endResize = (event: PointerEvent): void => {
    if (handle.hasPointerCapture(event.pointerId)) handle.releasePointerCapture(event.pointerId);
    delete workspace.dataset['resizing'];
    if (ws) safeWrite(store, KEY_SPLIT, serializeSplit(ws));
  };
  handle.addEventListener('pointerup', endResize);
  handle.addEventListener('pointercancel', endResize);
  handle.addEventListener('dblclick', () => {
    if (ws) apply(setRatio(ws, 50));
  });
  handle.addEventListener('keydown', (event) => {
    if (!ws) return;
    const ratio = ratioFromKey(ws.ratio, event.key);
    if (ratio === null) return;
    event.preventDefault();
    apply(setRatio(ws, ratio));
  });

  /* --- Routage : l'URL pilote le panneau principal (gauche) --- */
  startRouter(TOOL_IDS, DEFAULT_TOOL.id, (id) => {
    if (ws === null) {
      apply(parseSplit(safeRead(store, KEY_SPLIT), TOOL_IDS, id, DOCS));
      return;
    }
    const changed = ws.left !== id;
    apply(openLeft(ws, id), changed ? { focus: 'left' } : {});
  });

  installShortcuts({
    toolCount: TOOLS.length,
    onTool: (index) => {
      const tool = TOOLS[index];
      if (tool) navigate(tool.id);
    },
    onFocusInput: () => {
      const pane = ws?.split ? paneAt(activeSide) : left;
      pane.body.querySelector<HTMLElement>('input, textarea, select')?.focus();
    },
    onHelp: () => {
      if (!ws) return;
      if (!ws.split) {
        navigate(DOCS);
        return;
      }
      const next = placeDocs(ws, activeSide, DOCS);
      apply(next);
      paneAt(next.left === DOCS ? 'left' : 'right').focusTitle();
    },
    onToggleSidebar: toggleSidebar,
    onToggleSplit: toggleSplitMode,
  });
}
