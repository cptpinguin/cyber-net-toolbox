/**
 * Module « Documentation & Glossaire ».
 *
 * Navigation interne : boutons + scrollIntoView() + focus, JAMAIS de lien
 * "#ancre" (le routeur réécrirait tout fragment inconnu vers l'outil par
 * défaut). L'état (onglet, requête, filtre) vit en mémoire et disparaît au
 * démontage : rien dans l'URL, rien dans un stockage.
 */
import { routeHref } from '../../app/router';
import type { Teardown } from '../../app/types';
import { h, setText, type Child } from '../../lib/dom';
import { BASICS, START } from '../../data/docs';
import { GUIDES } from '../../data/guides';
import { DOCUMENTED_TOOLS, type DocChapter, type DocSection, type DocumentedTool, type GlossaryEntry, type Scenario } from '../../data/model';
import { SCENARIOS } from '../../data/scenarios';
import {
  GLOSSARY_BY_ID, RUBRICS, SORTED_GLOSSARY, TOOL_NAMES, buildCatalog, indexLetter, searchCatalog,
  type CatalogItem, type RubricId,
} from './catalog';
import { takePendingHelp } from './navigation';
import { marked, renderBlocks, renderRich, type RenderContext } from './render';
import { tokenize } from './search';

const domId = (kind: string, id: string): string => `doc-${kind}-${id}`;

/** Fait défiler jusqu'à un élément puis lui donne le focus (accessibilité clavier). */
function reveal(target: HTMLElement | null): void {
  if (!target) return;
  if (!target.hasAttribute('tabindex')) target.setAttribute('tabindex', '-1');
  target.scrollIntoView({ block: 'start' });
  target.focus({ preventScroll: true });
}

/* ------------------------------------------------------------------ */
/* Rendu des éléments de contenu                                       */
/* ------------------------------------------------------------------ */

function toolLink(tool: DocumentedTool): HTMLElement {
  return h('a', { attrs: { class: 'btn tool-link-btn', href: routeHref(tool) } }, `Ouvrir l'outil : ${TOOL_NAMES[tool]}`);
}

function sectionView(section: DocSection, ctx: RenderContext, open: boolean, withIds: boolean): HTMLDetailsElement {
  return h('details', { attrs: { class: 'doc-section', id: withIds ? domId('sec', section.id) : null, open } },
    h('summary', { attrs: { class: 'doc-summary' } },
      h('span', { attrs: { class: 'doc-summary-title' } }, marked(section.title, ctx.tokens)),
      h('span', { attrs: { class: 'doc-summary-text' } }, marked(section.summary, ctx.tokens)),
    ),
    h('div', { attrs: { class: 'doc-body' } }, renderBlocks(section.blocks, ctx)),
  );
}

const LEVEL_TONE = { débutant: 'ok', intermédiaire: 'info', avancé: 'warning' } as const;

function scenarioView(s: Scenario, ctx: RenderContext, open: boolean, withIds: boolean): HTMLDetailsElement {
  const heading = (text: string) => h('h4', { attrs: { class: 'doc-step-title' } }, text);
  return h('details', {
    attrs: { class: 'doc-section doc-scenario', id: withIds ? domId('sc', s.id) : null, open, 'data-tool': s.tool },
  },
  h('summary', { attrs: { class: 'doc-summary' } },
    h('span', { attrs: { class: 'doc-summary-title' } }, marked(s.title, ctx.tokens)),
    h('span', { attrs: { class: 'doc-summary-text' } },
      h('span', { attrs: { class: 'badge badge-special' } }, TOOL_NAMES[s.tool]), ' ',
      h('span', { attrs: { class: `badge badge-${LEVEL_TONE[s.level]}` } }, s.level),
    ),
  ),
  h('div', { attrs: { class: 'doc-body' } },
    heading('Contexte et problème rencontré'),
    renderBlocks(s.context, ctx),
    heading('Étape par étape dans l\'outil'),
    h('ol', { attrs: { class: 'doc-list doc-steps' } }, s.steps.map((step) => h('li', null, renderRich(step, ctx)))),
    heading('Interprétation du résultat'),
    renderBlocks(s.interpretation, ctx),
    h('div', { attrs: { class: 'callout callout-warning', role: 'note' } },
      h('p', { attrs: { class: 'callout-title' } }, h('span', { attrs: { class: 'badge badge-warning' } }, 'Pièges à éviter')),
      h('ul', { attrs: { class: 'doc-list' } }, s.pitfalls.map((pit) => h('li', null, renderRich(pit, ctx)))),
    ),
    h('div', { attrs: { class: 'toolbar toolbar-start' } }, toolLink(s.tool)),
  ));
}

function glossaryView(entry: GlossaryEntry, ctx: RenderContext, withIds: boolean): HTMLElement {
  const related = (entry.seeAlso ?? []).flatMap((id) => {
    const target = GLOSSARY_BY_ID.get(id);
    return target ? [target] : [];
  });
  return h('div', { attrs: { class: 'gl-entry' } },
    h('dt', { attrs: { class: 'gl-term', id: withIds ? domId('gl', entry.id) : null } },
      marked(entry.term, ctx.tokens),
      entry.aliases && entry.aliases.length > 0
        ? h('span', { attrs: { class: 'gl-aliases muted small' } }, ' · ', marked(entry.aliases.join(', '), ctx.tokens))
        : null,
    ),
    h('dd', { attrs: { class: 'gl-def' } },
      h('p', { attrs: { class: 'doc-p' } }, renderRich(entry.definition, ctx)),
      entry.reference ? h('p', { attrs: { class: 'muted small' } }, `Référence : ${entry.reference}`) : null,
      entry.tools.length > 0 || related.length > 0
        ? h('p', { attrs: { class: 'gl-links' } },
          entry.tools.map((tool) => h('a', { attrs: { class: 'badge badge-special gl-tool', href: routeHref(tool) } }, TOOL_NAMES[tool])),
          related.length > 0 ? h('span', { attrs: { class: 'muted small' } }, ' Voir aussi : ') : null,
          related.map((target, i) => [
            i > 0 ? ', ' : null,
            h('button', { attrs: { type: 'button', class: 'term-link' }, on: { click: () => ctx.onTerm(target.id) } }, target.term),
          ]),
        )
        : null,
    ),
  );
}

/* ------------------------------------------------------------------ */
/* Montage                                                             */
/* ------------------------------------------------------------------ */

export function mountDocs(container: HTMLElement): Teardown {
  const catalog = buildCatalog();
  let frame = 0;

  // Contexte de rendu des onglets (sans surlignage). onTerm est défini plus bas.
  const plain: RenderContext = { tokens: [], onTerm: (id) => openTerm(id) };

  /* --- Recherche --- */
  const search = h('input', {
    attrs: {
      type: 'search', id: 'doc-search', class: 'input doc-search-input', autocomplete: 'off', spellcheck: 'false',
      autocapitalize: 'off', autocorrect: 'off', enterkeyhint: 'search',
      placeholder: 'Rechercher : masque, port, jwt, hash, csp…', 'aria-describedby': 'doc-search-hint', 'aria-controls': 'doc-results',
    },
  });
  const clearButton = h('button', { attrs: { type: 'button', class: 'btn', hidden: true } }, 'Effacer');
  const status = h('p', { attrs: { class: 'muted small doc-status', role: 'status', 'aria-live': 'polite' } });

  /* --- Onglets --- */
  const tabs = new Map<RubricId, HTMLButtonElement>();
  const panels = new Map<RubricId, HTMLElement>();
  const tablist = h('div', { attrs: { class: 'doc-tabs', role: 'tablist', 'aria-label': 'Rubriques de la documentation' } });

  /* --- Panneau 1 : prise en main --- */
  const chapterHeader = (chapter: DocChapter, level: 'h2' | 'h3') =>
    h('header', { attrs: { class: 'doc-chapter-header' } },
      h(level, { attrs: { class: 'doc-chapter-title', id: domId('ch', chapter.id), tabindex: -1 } }, chapter.title),
      h('p', { attrs: { class: 'muted' } }, chapter.intro),
    );

  panels.set('start', h('div', null,
    chapterHeader(START, 'h2'),
    START.sections.map((s, i) => sectionView(s, plain, i === 0, true)),
  ));

  /* --- Panneaux 2 et 3 : fondamentaux et modes d'emploi (chapitres par outil) --- */
  type ChapterRubric = 'basics' | 'guides';
  const chapterSections: Record<ChapterRubric, Map<DocumentedTool, HTMLDetailsElement[]>> = { basics: new Map(), guides: new Map() };
  const CHAPTERS: Readonly<Record<ChapterRubric, readonly DocChapter[]>> = { basics: BASICS, guides: GUIDES };

  const chapterPanel = (rubric: ChapterRubric, tocLabel: string): HTMLElement => h('div', null,
    h('nav', { attrs: { class: 'doc-toc', 'aria-label': tocLabel } },
      h('p', { attrs: { class: 'doc-toc-title' } }, 'Table des matières'),
      h('ol', { attrs: { class: 'doc-toc-list' } }, CHAPTERS[rubric].map((chapter) => h('li', null,
        h('button', {
          attrs: { type: 'button', class: 'doc-toc-link' },
          on: { click: () => reveal(document.getElementById(domId('ch', chapter.id))) },
        }, chapter.title),
      ))),
    ),
    CHAPTERS[rubric].map((chapter) => {
      const sections = chapter.sections.map((s) => sectionView(s, plain, false, true));
      const tool = chapter.tool;
      if (tool) chapterSections[rubric].set(tool, sections);
      const other: ChapterRubric = rubric === 'guides' ? 'basics' : 'guides';
      return h('section', { attrs: { class: 'doc-chapter' } },
        chapterHeader(chapter, 'h2'),
        sections,
        tool
          ? h('div', { attrs: { class: 'toolbar toolbar-start' } },
            h('button', { attrs: { type: 'button', class: 'btn' }, on: { click: () => openChapter(other, tool) } },
              rubric === 'guides' ? `Approfondir les notions : ${TOOL_NAMES[tool]}` : `Lire le mode d'emploi : ${TOOL_NAMES[tool]}`),
            h('button', { attrs: { type: 'button', class: 'btn' }, on: { click: () => showScenarios(tool) } },
              `Voir les exemples : ${TOOL_NAMES[tool]}`),
            toolLink(tool))
          : null,
      );
    }),
  );
  panels.set('basics', chapterPanel('basics', 'Chapitres des fondamentaux'));
  panels.set('guides', h('div', null,
    h('p', { attrs: { class: 'muted' } },
      'La notice de chaque outil : à quoi il sert, chaque champ de l\'écran, comment lire les résultats, puis comment les appliquer, vérifier et annuler. '
      + 'Les exemples concrets sont dans l\'onglet « Exemples ».'),
    chapterPanel('guides', 'Modes d\'emploi par outil'),
  ));

  /* --- Panneau 4 : exemples (scénarios, filtre par outil) --- */
  const scenarioNodes = SCENARIOS.map((s) => ({ tool: s.tool, node: scenarioView(s, plain, false, true) }));
  const filterButtons = new Map<DocumentedTool | 'all', HTMLButtonElement>();
  const applyFilter = (filter: DocumentedTool | 'all'): void => {
    for (const { tool, node } of scenarioNodes) node.hidden = filter !== 'all' && tool !== filter;
    for (const [key, button] of filterButtons) button.setAttribute('aria-pressed', String(key === filter));
  };
  const filterBar = h('div', { attrs: { class: 'doc-filters', role: 'group', 'aria-label': 'Filtrer les exemples par outil' } },
    (['all', ...DOCUMENTED_TOOLS] as const).map((key) => {
      const count = key === 'all' ? SCENARIOS.length : SCENARIOS.filter((s) => s.tool === key).length;
      const button = h('button', {
        attrs: { type: 'button', class: 'btn doc-filter', 'aria-pressed': key === 'all' ? 'true' : 'false' },
        on: { click: () => applyFilter(key) },
      }, `${key === 'all' ? 'Tous' : TOOL_NAMES[key]} (${count})`);
      filterButtons.set(key, button);
      return button;
    }),
  );
  panels.set('scenarios', h('div', null,
    h('p', { attrs: { class: 'muted' } },
      'Des cas concrets résolus de bout en bout. Chaque exemple suit la même structure : contexte, étapes dans l\'outil, interprétation, pièges. Pour la notice de l\'écran lui-même, voir l\'onglet « Modes d\'emploi ». '
      + 'Les adresses et domaines utilisés sont réservés à la documentation (RFC 5737, RFC 2606) : ne les remplacez jamais par des données réelles de votre entreprise dans un support partagé.'),
    filterBar,
    scenarioNodes.map((s) => s.node),
  ));

  /* --- Panneau 5 : glossaire (index A-Z) --- */
  const letters = [...new Set(SORTED_GLOSSARY.map((e) => indexLetter(e.term)))];
  panels.set('glossary', h('div', null,
    h('p', { attrs: { class: 'muted' } },
      `${SORTED_GLOSSARY.length} termes. Tapez un mot dans la recherche pour afficher immédiatement sa définition et l'outil associé.`),
    h('nav', { attrs: { class: 'gl-index', 'aria-label': 'Index alphabétique' } },
      'ABCDEFGHIJKLMNOPQRSTUVWXYZ'.split('').map((letter) => h('button', {
        attrs: { type: 'button', class: 'gl-letter', disabled: !letters.includes(letter), 'aria-label': `Lettre ${letter}` },
        on: { click: () => reveal(document.getElementById(domId('letter', letter))) },
      }, letter)),
    ),
    letters.map((letter) => h('section', { attrs: { class: 'gl-group' } },
      h('h2', { attrs: { class: 'gl-letter-title', id: domId('letter', letter), tabindex: -1 } }, letter),
      h('dl', { attrs: { class: 'gl-list' } },
        SORTED_GLOSSARY.filter((e) => indexLetter(e.term) === letter).map((e) => glossaryView(e, plain, true))),
    )),
  ));

  /* --- Assemblage des onglets (motif WAI-ARIA « tabs ») --- */
  let active: RubricId = 'start';
  const select = (id: RubricId, focusTab = false): void => {
    active = id;
    for (const [key, tab] of tabs) {
      const selected = key === id;
      tab.setAttribute('aria-selected', String(selected));
      tab.tabIndex = selected ? 0 : -1;
      panels.get(key)!.hidden = !selected;
    }
    if (focusTab) tabs.get(id)!.focus();
  };
  for (const rubric of RUBRICS) {
    const tab = h('button', {
      attrs: {
        type: 'button', role: 'tab', class: 'doc-tab', id: domId('tab', rubric.id),
        'aria-controls': domId('panel', rubric.id), 'aria-selected': 'false', tabindex: -1,
      },
      on: { click: () => select(rubric.id) },
    }, rubric.label);
    tabs.set(rubric.id, tab);
    tablist.append(tab);
    const panel = panels.get(rubric.id)!;
    panel.id = domId('panel', rubric.id);
    panel.className = 'doc-panel';
    panel.setAttribute('role', 'tabpanel');
    panel.setAttribute('aria-labelledby', domId('tab', rubric.id));
  }
  tablist.addEventListener('keydown', (event) => {
    const order = RUBRICS.map((r) => r.id);
    const index = order.indexOf(active);
    const moves: Readonly<Record<string, number>> = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: order.length - 1 };
    const next = moves[event.key];
    if (next === undefined) return;
    event.preventDefault();
    select(order[(next + order.length) % order.length]!, true);
  });

  /* --- Résultats de recherche --- */
  const results = h('div', { attrs: { class: 'doc-results', id: 'doc-results', hidden: true } });
  const tabbed = h('div', null, tablist, [...panels.values()]);

  const GROUP_ORDER: readonly RubricId[] = ['glossary', 'guides', 'basics', 'scenarios', 'start'];
  const renderHit = (item: CatalogItem, ctx: RenderContext): Child => {
    switch (item.kind) {
      case 'section': return sectionView(item.section, ctx, true, false);
      case 'scenario': return scenarioView(item.scenario, ctx, true, false);
      case 'glossary': return h('dl', { attrs: { class: 'gl-list' } }, glossaryView(item.entry, ctx, false));
    }
  };

  const runSearch = (): void => {
    const query = search.value;
    const tokens = tokenize(query);
    clearButton.hidden = query === '';
    if (tokens.length === 0) {
      results.hidden = true;
      tabbed.hidden = false;
      results.replaceChildren();
      setText(status, '');
      return;
    }
    const hits = searchCatalog(catalog, query);
    const ctx: RenderContext = { tokens, onTerm: (id) => openTerm(id) };
    tabbed.hidden = true;
    results.hidden = false;
    setText(status, hits.length === 0 ? 'Aucun résultat.' : `${hits.length} résultat${hits.length > 1 ? 's' : ''}.`);
    results.replaceChildren(...GROUP_ORDER.flatMap((rubric) => {
      const group = hits.filter((hit) => hit.item.rubric === rubric);
      if (group.length === 0) return [];
      const label = RUBRICS.find((r) => r.id === rubric)!.label;
      return [h('section', { attrs: { class: 'doc-result-group' } },
        h('h2', { attrs: { class: 'doc-chapter-title' } }, `${label} (${group.length})`),
        group.map((hit) => renderHit(hit.item, ctx)),
      )];
    }));
  };
  search.addEventListener('input', runSearch);
  clearButton.addEventListener('click', () => {
    search.value = '';
    runSearch();
    search.focus();
  });

  /* --- Actions transverses --- */
  const leaveSearch = (): void => {
    if (search.value !== '') {
      search.value = '';
      runSearch();
    }
  };
  function openTerm(id: string): void {
    leaveSearch();
    select('glossary');
    reveal(document.getElementById(domId('gl', id)));
  }
  function openChapter(rubric: ChapterRubric, tool: DocumentedTool): void {
    leaveSearch();
    select(rubric);
    const first = chapterSections[rubric].get(tool)?.[0];
    if (first) first.open = true;
    const chapter = CHAPTERS[rubric].find((ch) => ch.tool === tool);
    if (chapter) reveal(document.getElementById(domId('ch', chapter.id)));
  }
  function showScenarios(tool: DocumentedTool): void {
    leaveSearch();
    select('scenarios');
    applyFilter(tool);
    reveal(tabs.get('scenarios')!);
  }

  container.append(
    h('div', { attrs: { class: 'doc-search' } },
      h('label', { attrs: { for: 'doc-search', class: 'field-label' } }, 'Rechercher dans la documentation'),
      h('div', { attrs: { class: 'doc-search-row' } }, search, clearButton),
      h('p', { attrs: { class: 'field-hint', id: 'doc-search-hint' } },
        'Recherche instantanée et locale, insensible aux accents et à la casse. Tous les mots doivent apparaître. La saisie n\'est jamais écrite dans l\'URL.'),
      status,
    ),
    tabbed,
    results,
  );

  /* --- Aide contextuelle demandée depuis un outil --- */
  const help = takePendingHelp();
  if (help) {
    select('guides');
    // Après le focus du titre par le shell : on attend la prochaine image.
    frame = window.requestAnimationFrame(() => openChapter('guides', help));
  } else {
    select('start');
  }

  return () => window.cancelAnimationFrame(frame);
}
