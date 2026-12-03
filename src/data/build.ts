/**
 * Constructeurs concis pour écrire le contenu documentaire lisiblement.
 * Ils ne produisent que des objets de données typés : aucun DOM ici.
 */
import type { Severity } from '../lib/findings';
import type { Block, DocumentedTool, Inline, Rich } from './model';

/** Identifiant kebab-case sans accents : « Masque de sous-réseau » -> « masque-de-sous-reseau ». */
export function slug(text: string): string {
  return text
    .toLowerCase()
    .normalize('NFD')
    .replace(/\p{M}/gu, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

/** Renvoi vers le glossaire. L'identifiant vaut slug(label) sauf s'il est précisé. */
export const t = (label: string, id: string = slug(label)): Inline => ({ term: id, label });
export const c = (code: string): Inline => ({ code });
export const k = (kbd: string): Inline => ({ kbd });
export const b = (strong: string): Inline => ({ strong });
export const go = (tool: DocumentedTool, label: string): Inline => ({ tool, label });

export const p = (...text: Inline[]): Block => ({ kind: 'p', text });
export const ul = (...items: Rich[]): Block => ({ kind: 'list', ordered: false, items });
export const ol = (...items: Rich[]): Block => ({ kind: 'list', ordered: true, items });
export const code = (title: string, content: string): Block => ({ kind: 'code', title, code: content });
export const callout = (tone: Severity, title: string, ...text: Inline[]): Block => ({ kind: 'callout', tone, title, text });

/** Cellule : texte simple ou texte enrichi. */
export type Cell = string | Rich;

export const table = (caption: string, head: readonly string[], rows: readonly (readonly Cell[])[]): Block => ({
  kind: 'table',
  caption,
  head,
  rows: rows.map((row) => row.map((cell) => (typeof cell === 'string' ? [cell] : cell))),
});
