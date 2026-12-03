/**
 * Vérificateur de la règle éditoriale « première occurrence expliquée »
 * (voir model.ts). Logique pure, utilisée par data.test.ts uniquement.
 *
 * Pour chaque unité (section ou scénario), on parcourt le texte dans l'ordre
 * de lecture. La première occurrence d'un terme du glossaire doit être :
 *  - soit un renvoi { term } vers cette entrée ;
 *  - soit immédiatement suivie d'une parenthèse explicative « terme (…) ».
 * Les blocs de code et { code } sont ignorés : ce sont des citations littérales.
 *
 * Limite assumée : détection par mots exacts (termes et alias). Une forme
 * fléchie absente des alias n'est pas détectée ; la relecture humaine reste
 * nécessaire, ce test garantit un plancher.
 */
import type { Block, GlossaryEntry, Rich } from './model';

const norm = (text: string): string => text.toLowerCase().normalize('NFD').replace(/\p{M}/gu, '');
const escapeRegExp = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

interface Detector {
  readonly id: string;
  readonly pattern: RegExp;
}

export function buildDetectors(glossary: readonly GlossaryEntry[]): Detector[] {
  const detectors: Detector[] = [];
  for (const entry of glossary) {
    if (entry.detect === false) continue;
    const head = entry.term.replace(/\s*\(.*\)\s*$/, '');
    const keys = new Set([head, ...(entry.aliases ?? [])].map(norm).filter((key) => key.length > 1));
    for (const key of keys) {
      detectors.push({ id: entry.id, pattern: new RegExp(`(?<![\\p{L}\\p{N}])${escapeRegExp(key)}(?![\\p{L}\\p{N}])`, 'gu') });
    }
  }
  return detectors;
}

export type Segment = { readonly text: string } | { readonly term: string };

export function richSegments(rich: Rich): Segment[] {
  const out: Segment[] = [];
  for (const inline of rich) {
    if (typeof inline === 'string') out.push({ text: inline });
    else if ('strong' in inline) out.push({ text: inline.strong });
    else if ('term' in inline) out.push({ term: inline.term });
    // code, kbd, tool : ignorés (citations littérales ou noms d'outil).
  }
  return out;
}

export function blockSegments(block: Block): Segment[] {
  switch (block.kind) {
    case 'p': return richSegments(block.text);
    case 'list': return block.items.flatMap(richSegments);
    case 'code': return [];
    case 'table': return [{ text: block.caption }, ...block.head.map((text) => ({ text })), ...block.rows.flat().flatMap(richSegments)];
    case 'callout': return [{ text: block.title }, ...richSegments(block.text)];
  }
}

export interface Violation {
  readonly unit: string;
  readonly term: string;
  readonly excerpt: string;
}

export function checkUnit(unit: string, segments: readonly Segment[], detectors: readonly Detector[]): Violation[] {
  const introduced = new Set<string>();
  const violations: Violation[] = [];
  for (const segment of segments) {
    if ('term' in segment) {
      introduced.add(segment.term);
      continue;
    }
    const text = norm(segment.text);
    const matches: { id: string; start: number; end: number }[] = [];
    for (const detector of detectors) {
      for (const match of text.matchAll(detector.pattern)) {
        matches.push({ id: detector.id, start: match.index, end: match.index + match[0].length });
      }
    }
    matches.sort((a, b) => a.start - b.start);
    for (const match of matches) {
      if (introduced.has(match.id)) continue;
      introduced.add(match.id);
      if (/^\s*\(/.test(text.slice(match.end))) continue;
      violations.push({
        unit,
        term: match.id,
        excerpt: segment.text.slice(Math.max(0, match.start - 30), match.end + 30),
      });
    }
  }
  return violations;
}
