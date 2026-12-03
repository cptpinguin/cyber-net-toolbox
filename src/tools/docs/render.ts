/**
 * Rendu du contenu documentaire, EXCLUSIVEMENT via h() (invariant 3).
 * Le surlignage de recherche découpe le texte en nœuds texte et <mark> :
 * aucune chaîne n'est jamais interprétée comme du HTML.
 */
import { routeHref } from '../../app/router';
import { codeBlock } from '../../lib/components';
import { h, type Child } from '../../lib/dom';
import type { Block, Inline, Rich } from '../../data/model';
import { highlightRanges } from './search';

export interface RenderContext {
  /** Mots de recherche normalisés à surligner (vide hors recherche). */
  readonly tokens: readonly string[];
  /** Ouvre l'entrée du glossaire correspondante. */
  readonly onTerm: (id: string) => void;
}

/** Texte brut avec occurrences de recherche entourées de <mark>. */
export function marked(text: string, tokens: readonly string[]): Child[] {
  const ranges = highlightRanges(text, tokens);
  if (ranges.length === 0) return [text];
  const out: Child[] = [];
  let cursor = 0;
  for (const [start, end] of ranges) {
    if (start > cursor) out.push(text.slice(cursor, start));
    out.push(h('mark', null, text.slice(start, end)));
    cursor = end;
  }
  if (cursor < text.length) out.push(text.slice(cursor));
  return out;
}

export function renderInline(inline: Inline, ctx: RenderContext): Child {
  if (typeof inline === 'string') return marked(inline, ctx.tokens);
  if ('code' in inline) return h('code', null, marked(inline.code, ctx.tokens));
  if ('kbd' in inline) return h('kbd', null, inline.kbd);
  if ('strong' in inline) return h('strong', null, marked(inline.strong, ctx.tokens));
  if ('term' in inline) {
    const id = inline.term;
    return h('button', {
      attrs: { type: 'button', class: 'term-link', title: 'Voir la définition dans le glossaire', 'data-term': id },
      on: { click: () => ctx.onTerm(id) },
    }, marked(inline.label, ctx.tokens));
  }
  return h('a', { attrs: { class: 'tool-link', href: routeHref(inline.tool) } }, inline.label);
}

export function renderRich(rich: Rich, ctx: RenderContext): Child[] {
  return rich.map((inline) => renderInline(inline, ctx));
}

const CALLOUT_LABEL = { danger: 'Danger', warning: 'Piège', info: 'À savoir', ok: 'Bonne pratique' } as const;

export function renderBlock(block: Block, ctx: RenderContext): HTMLElement {
  switch (block.kind) {
    case 'p':
      return h('p', { attrs: { class: 'doc-p' } }, renderRich(block.text, ctx));
    case 'list':
      return h(block.ordered ? 'ol' : 'ul', { attrs: { class: 'doc-list' } },
        block.items.map((item) => h('li', null, renderRich(item, ctx))));
    case 'code':
      return codeBlock(block.title, block.code).element;
    case 'table':
      // Conteneur défilant : une table plus large que le panneau défile seule.
      return h('div', { attrs: { class: 'table-scroll', role: 'region', 'aria-label': block.caption, tabindex: 0 } },
        h('table', { attrs: { class: 'result-table doc-table' } },
          h('caption', { attrs: { class: 'doc-caption' } }, block.caption),
          h('thead', null, h('tr', null, block.head.map((cell) => h('th', { attrs: { scope: 'col' } }, cell)))),
          h('tbody', null, block.rows.map((row) => h('tr', null,
            row.map((cell) => h('td', null, renderRich(cell, ctx)))))),
        ));
    case 'callout':
      return h('div', { attrs: { class: `callout callout-${block.tone}`, role: 'note' } },
        h('p', { attrs: { class: 'callout-title' } },
          h('span', { attrs: { class: `badge badge-${block.tone}` } }, CALLOUT_LABEL[block.tone]),
          ' ', marked(block.title, ctx.tokens)),
        h('p', { attrs: { class: 'callout-text' } }, renderRich(block.text, ctx)),
      );
  }
}

export function renderBlocks(blocks: readonly Block[], ctx: RenderContext): HTMLElement[] {
  return blocks.map((block) => renderBlock(block, ctx));
}
