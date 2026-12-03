/**
 * Recherche plein texte en mémoire, sans dépendance ni requête réseau.
 * La requête n'est jamais écrite dans l'URL ni dans un stockage (invariant 2).
 */

/** Minuscules sans diacritiques : « Réseau » et « reseau » deviennent identiques. */
export function normalize(text: string): string {
  return text.toLowerCase().normalize('NFD').replace(/\p{M}/gu, '');
}

/** Mots de la requête, normalisés et dédoublonnés. */
export function tokenize(query: string): string[] {
  return [...new Set(normalize(query).split(/\s+/).filter((w) => w !== ''))];
}

export interface SearchDoc {
  readonly title: string;
  /** Alias et mots-clés. */
  readonly keys: readonly string[];
  readonly body: string;
}

export interface PreparedDoc {
  readonly title: string;
  readonly keys: string;
  readonly body: string;
}

/** Normalisation faite une seule fois, au chargement. */
export function prepare(doc: SearchDoc): PreparedDoc {
  return { title: normalize(doc.title), keys: normalize(doc.keys.join(' | ')), body: normalize(doc.body) };
}

/**
 * Score de pertinence ; 0 si un mot de la requête est absent (ET logique).
 * Titre : 3 points, alias ou mot-clé : 2, corps : 1. Bonus si le titre
 * commence par le premier mot (« port » classe « Port » avant « Transport »).
 */
export function score(doc: PreparedDoc, tokens: readonly string[]): number {
  if (tokens.length === 0) return 0;
  let total = 0;
  for (const token of tokens) {
    if (doc.title.includes(token)) total += 3;
    else if (doc.keys.includes(token)) total += 2;
    else if (doc.body.includes(token)) total += 1;
    else return 0;
  }
  if (doc.title.startsWith(tokens[0]!)) total += 2;
  return total;
}

export type Range = readonly [start: number, end: number];

/**
 * Plages à surligner dans le texte ORIGINAL (accents conservés). La
 * normalisation se fait caractère par caractère pour garder la
 * correspondance entre positions normalisées et positions d'origine.
 */
export function highlightRanges(text: string, tokens: readonly string[]): Range[] {
  if (tokens.length === 0 || text === '') return [];
  let normalized = '';
  // Pour chaque unité du texte normalisé : début et fin du caractère d'origine.
  const starts: number[] = [];
  const ends: number[] = [];
  let index = 0;
  for (const char of text) {
    const n = normalize(char);
    for (let i = 0; i < n.length; i += 1) {
      starts.push(index);
      ends.push(index + char.length);
    }
    normalized += n;
    index += char.length;
  }

  const raw: [number, number][] = [];
  for (const token of tokens) {
    let from = normalized.indexOf(token);
    while (from !== -1) {
      raw.push([starts[from]!, ends[from + token.length - 1]!]);
      from = normalized.indexOf(token, from + token.length);
    }
  }
  raw.sort((a, b) => a[0] - b[0]);
  const merged: [number, number][] = [];
  for (const range of raw) {
    const last = merged[merged.length - 1];
    if (last && range[0] <= last[1]) last[1] = Math.max(last[1], range[1]);
    else merged.push([range[0], range[1]]);
  }
  return merged;
}
