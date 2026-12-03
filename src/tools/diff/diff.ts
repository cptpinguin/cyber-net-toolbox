/**
 * Comparaison ligne par ligne par plus longue sous-séquence commune (LCS,
 * Longest Common Subsequence) : les lignes de la LCS sont « inchangées »,
 * les autres sont supprimées (avant) ou ajoutées (après).
 *
 * Algorithme : programmation dynamique classique en O(n × m) après
 * élagage du préfixe et du suffixe communs (cas courant d'un fichier de
 * configuration peu modifié). La table est bornée (MAX_CELLS) pour ne jamais
 * bloquer l'onglet.
 *
 * Logique pure, sans DOM.
 */
import { err, ok, type Result } from '../../lib/result';

export const MAX_LINES = 20_000;
/** Taille maximale de la table LCS (lignes restantes avant × après). */
export const MAX_CELLS = 4_000_000;

export type DiffKind = 'equal' | 'add' | 'del';

export interface DiffLine {
  readonly kind: DiffKind;
  /** Numéro dans le texte d'origine (absent pour un ajout). */
  readonly oldNo: number | null;
  /** Numéro dans le texte modifié (absent pour une suppression). */
  readonly newNo: number | null;
  readonly text: string;
}

export interface DiffStats {
  readonly added: number;
  readonly removed: number;
  readonly unchanged: number;
}

export interface DiffResult {
  readonly lines: readonly DiffLine[];
  readonly stats: DiffStats;
  readonly identical: boolean;
  /** Fins de ligne Windows (CRLF) détectées puis normalisées. */
  readonly crlf: boolean;
}

export interface DiffOptions {
  /** Ignorer les espaces et tabulations en fin de ligne pour la comparaison. */
  readonly ignoreTrailingWhitespace: boolean;
}

/** Découpe en lignes ; un saut de ligne final ne crée pas de ligne vide supplémentaire. */
export function splitLines(text: string): string[] {
  if (text === '') return [];
  const normalized = text.replace(/\r\n?/g, '\n');
  const lines = normalized.split('\n');
  if (lines[lines.length - 1] === '') lines.pop();
  return lines;
}

/**
 * Table LCS « depuis la fin » : cell(i, j) = longueur de la LCS de a[i..] et
 * b[j..]. Uint16 suffit : la LCS ne dépasse pas min(n, m), lui-même borné
 * par MAX_CELLS (min(n, m)² ≤ n × m ≤ 4 000 000, donc min ≤ 2000). Mémoire : 8 Mo au plus.
 */
function lcsTable(a: readonly string[], b: readonly string[]): Uint16Array {
  const n = a.length;
  const m = b.length;
  const width = m + 1;
  const table = new Uint16Array((n + 1) * width);
  for (let i = n - 1; i >= 0; i -= 1) {
    for (let j = m - 1; j >= 0; j -= 1) {
      table[i * width + j] = a[i] === b[j]
        ? table[(i + 1) * width + j + 1]! + 1
        : Math.max(table[(i + 1) * width + j]!, table[i * width + j + 1]!);
    }
  }
  return table;
}

export function diffLines(before: string, after: string, options: DiffOptions): Result<DiffResult> {
  const crlf = /\r\n/.test(before) || /\r\n/.test(after);
  const a = splitLines(before);
  const b = splitLines(after);
  if (a.length > MAX_LINES || b.length > MAX_LINES) {
    return err(`Texte trop long : ${MAX_LINES.toLocaleString('fr-FR')} lignes au maximum par côté. Pour de gros fichiers, utilisez diff -u en ligne de commande.`);
  }
  const key = options.ignoreTrailingWhitespace ? (line: string) => line.replace(/[ \t]+$/, '') : (line: string) => line;
  const ka = a.map(key);
  const kb = b.map(key);

  // Élagage : préfixe et suffixe communs.
  let prefix = 0;
  while (prefix < ka.length && prefix < kb.length && ka[prefix] === kb[prefix]) prefix += 1;
  let suffix = 0;
  while (
    suffix < ka.length - prefix && suffix < kb.length - prefix
    && ka[ka.length - 1 - suffix] === kb[kb.length - 1 - suffix]
  ) suffix += 1;

  const midA = ka.slice(prefix, ka.length - suffix);
  const midB = kb.slice(prefix, kb.length - suffix);
  if (midA.length * midB.length > MAX_CELLS) {
    return err('Les deux textes diffèrent trop pour être comparés ici sans ralentir le navigateur. Utilisez diff -u en ligne de commande.');
  }

  const lines: DiffLine[] = [];
  for (let i = 0; i < prefix; i += 1) lines.push({ kind: 'equal', oldNo: i + 1, newNo: i + 1, text: b[i]! });

  const table = lcsTable(midA, midB);
  const width = midB.length + 1;
  let i = 0;
  let j = 0;
  const n = midA.length;
  const m = midB.length;
  while (i < n || j < m) {
    if (i < n && j < m && midA[i] === midB[j]) {
      lines.push({ kind: 'equal', oldNo: prefix + i + 1, newNo: prefix + j + 1, text: b[prefix + j]! });
      i += 1;
      j += 1;
    } else if (j === m || (i < n && table[(i + 1) * width + j]! >= table[i * width + j + 1]!)) {
      // À égalité, la suppression passe avant l'ajout (convention de diff -u).
      lines.push({ kind: 'del', oldNo: prefix + i + 1, newNo: null, text: a[prefix + i]! });
      i += 1;
    } else {
      lines.push({ kind: 'add', oldNo: null, newNo: prefix + j + 1, text: b[prefix + j]! });
      j += 1;
    }
  }

  for (let s = 0; s < suffix; s += 1) {
    const oldIndex = a.length - suffix + s;
    const newIndex = b.length - suffix + s;
    lines.push({ kind: 'equal', oldNo: oldIndex + 1, newNo: newIndex + 1, text: b[newIndex]! });
  }

  const stats: DiffStats = {
    added: lines.filter((l) => l.kind === 'add').length,
    removed: lines.filter((l) => l.kind === 'del').length,
    unchanged: lines.filter((l) => l.kind === 'equal').length,
  };
  return ok({ lines, stats, identical: stats.added === 0 && stats.removed === 0, crlf });
}

/* ------------------------------------------------------------------ */
/* Format unifié (diff -u)                                             */
/* ------------------------------------------------------------------ */

const range = (start: number, count: number): string => (count === 1 ? `${start}` : `${count === 0 ? start - 1 : start},${count}`);

/**
 * Sortie au format unifié, celui de « diff -u » et de « git diff » : en-têtes
 * ---/+++, blocs (hunks) « @@ -l,s +l,s @@ » avec `context` lignes de contexte.
 */
export function unifiedDiff(result: DiffResult, labels: { readonly before: string; readonly after: string }, context = 3): string {
  const { lines } = result;
  if (result.identical) return '';
  const changed = lines.map((l, index) => (l.kind === 'equal' ? -1 : index)).filter((index) => index >= 0);
  const hunks: [number, number][] = [];
  for (const index of changed) {
    const start = Math.max(0, index - context);
    const end = Math.min(lines.length - 1, index + context);
    const last = hunks[hunks.length - 1];
    if (last && start <= last[1] + 1) last[1] = Math.max(last[1], end);
    else hunks.push([start, end]);
  }
  const out = [`--- ${labels.before}`, `+++ ${labels.after}`];
  for (const [start, end] of hunks) {
    const slice = lines.slice(start, end + 1);
    const oldCount = slice.filter((l) => l.kind !== 'add').length;
    const newCount = slice.filter((l) => l.kind !== 'del').length;
    // Première ligne de chaque côté : celle du hunk, ou la position d'insertion.
    const firstOld = slice.find((l) => l.oldNo !== null)?.oldNo ?? (lines.slice(0, start).filter((l) => l.kind !== 'add').length + 1);
    const firstNew = slice.find((l) => l.newNo !== null)?.newNo ?? (lines.slice(0, start).filter((l) => l.kind !== 'del').length + 1);
    out.push(`@@ -${range(firstOld, oldCount)} +${range(firstNew, newCount)} @@`);
    for (const l of slice) out.push(`${l.kind === 'add' ? '+' : l.kind === 'del' ? '-' : ' '}${l.text}`);
  }
  return out.join('\n');
}
