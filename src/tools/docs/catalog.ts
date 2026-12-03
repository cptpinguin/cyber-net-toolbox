/**
 * Assemblage du contenu en index de recherche. Logique pure (aucun DOM),
 * testée en environnement node.
 */
import { BASICS, START } from '../../data/docs';
import { GLOSSARY } from '../../data/glossary';
import { GUIDES } from '../../data/guides';
import type { Block, DocChapter, DocSection, DocumentedTool, GlossaryEntry, Rich, Scenario } from '../../data/model';
import { SCENARIOS } from '../../data/scenarios';
import { prepare, score, tokenize, type PreparedDoc } from './search';

export type RubricId = 'start' | 'basics' | 'guides' | 'scenarios' | 'glossary';

export const RUBRICS: readonly { readonly id: RubricId; readonly label: string }[] = [
  { id: 'start', label: 'Prise en main' },
  { id: 'basics', label: 'Fondamentaux' },
  { id: 'guides', label: 'Modes d\'emploi' },
  { id: 'scenarios', label: 'Exemples' },
  { id: 'glossary', label: 'Glossaire' },
];

/** Libellés courts des outils (vérifiés contre registry.ts par test, sans import circulaire). */
export const TOOL_NAMES: Readonly<Record<DocumentedTool, string>> = {
  cidr: 'Sous-réseaux CIDR',
  firewall: 'Pare-feu ufw / nftables',
  headers: 'En-têtes HTTP',
  chmod: 'Permissions chmod',
  lvm: 'Stockage LVM',
  regex: 'Regex / Logs',
  diff: 'Comparateur diff',
  jwt: 'Inspecteur JWT',
  encoding: 'Encodage / Hachage',
  ssh: 'SSH / sshd',
  secrets: 'Secrets / Entropie',
};

/* ------------------------------------------------------------------ */
/* Aplatissement en texte brut                                         */
/* ------------------------------------------------------------------ */

export function richText(rich: Rich): string {
  return rich.map((inline) => {
    if (typeof inline === 'string') return inline;
    if ('code' in inline) return inline.code;
    if ('kbd' in inline) return inline.kbd;
    if ('strong' in inline) return inline.strong;
    return inline.label;
  }).join('');
}

export function blockText(block: Block): string {
  switch (block.kind) {
    case 'p': return richText(block.text);
    case 'list': return block.items.map(richText).join('\n');
    case 'code': return `${block.title}\n${block.code}`;
    case 'table': return [block.caption, block.head.join(' '), ...block.rows.map((r) => r.map(richText).join(' '))].join('\n');
    case 'callout': return `${block.title}\n${richText(block.text)}`;
  }
}

export const blocksText = (blocks: readonly Block[]): string => blocks.map(blockText).join('\n');

export function scenarioText(s: Scenario): string {
  return [blocksText(s.context), s.steps.map(richText).join('\n'), blocksText(s.interpretation), s.pitfalls.map(richText).join('\n')].join('\n');
}

/* ------------------------------------------------------------------ */
/* Index                                                               */
/* ------------------------------------------------------------------ */

/** Rubriques faites de chapitres et de sections (et non de scénarios ou de termes). */
export type SectionRubric = 'start' | 'basics' | 'guides';

export type CatalogItem =
  | { readonly kind: 'section'; readonly rubric: SectionRubric; readonly chapter: DocChapter; readonly section: DocSection }
  | { readonly kind: 'scenario'; readonly rubric: 'scenarios'; readonly scenario: Scenario }
  | { readonly kind: 'glossary'; readonly rubric: 'glossary'; readonly entry: GlossaryEntry };

export interface CatalogEntry {
  readonly item: CatalogItem;
  readonly prepared: PreparedDoc;
}

const COLLATOR = new Intl.Collator('fr', { sensitivity: 'base' });

/** Glossaire trié alphabétiquement (règles du français : « É » avec les « E »). */
export const SORTED_GLOSSARY: readonly GlossaryEntry[] = [...GLOSSARY].sort((a, b) => COLLATOR.compare(a.term, b.term));

export const GLOSSARY_BY_ID: ReadonlyMap<string, GlossaryEntry> = new Map(GLOSSARY.map((e) => [e.id, e]));

/** Lettre d'index d'un terme (« Échap » -> « E »), « # » hors alphabet. */
export function indexLetter(term: string): string {
  const first = term.normalize('NFD').replace(/\p{M}/gu, '').charAt(0).toUpperCase();
  return /[A-Z]/.test(first) ? first : '#';
}

export function buildCatalog(): CatalogEntry[] {
  const entries: CatalogEntry[] = [];
  const addSections = (rubric: SectionRubric, chapter: DocChapter) => {
    for (const section of chapter.sections) {
      entries.push({
        item: { kind: 'section', rubric, chapter, section },
        prepared: prepare({
          title: section.title,
          keys: [chapter.title, section.summary, ...(section.keywords ?? [])],
          body: blocksText(section.blocks),
        }),
      });
    }
  };
  addSections('start', START);
  for (const chapter of BASICS) addSections('basics', chapter);
  for (const chapter of GUIDES) addSections('guides', chapter);
  for (const scenario of SCENARIOS) {
    entries.push({
      item: { kind: 'scenario', rubric: 'scenarios', scenario },
      prepared: prepare({ title: scenario.title, keys: [TOOL_NAMES[scenario.tool], scenario.level, ...(scenario.keywords ?? [])], body: scenarioText(scenario) }),
    });
  }
  for (const entry of SORTED_GLOSSARY) {
    entries.push({
      item: { kind: 'glossary', rubric: 'glossary', entry },
      prepared: prepare({ title: entry.term, keys: [...(entry.aliases ?? []), entry.reference ?? ''], body: richText(entry.definition) }),
    });
  }
  return entries;
}

export interface SearchHit {
  readonly item: CatalogItem;
  readonly score: number;
}

/** Résultats triés par score décroissant ; l'ordre du document départage. */
export function searchCatalog(catalog: readonly CatalogEntry[], query: string): SearchHit[] {
  const tokens = tokenize(query);
  return catalog
    .map((entry, order) => ({ item: entry.item, score: score(entry.prepared, tokens), order }))
    .filter((hit) => hit.score > 0)
    .sort((a, b) => b.score - a.score || a.order - b.order)
    .map(({ item, score: s }) => ({ item, score: s }));
}
