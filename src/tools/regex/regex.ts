/**
 * Testeur d'expressions régulières orienté journaux (logs).
 *
 * Garde-fou anti-ReDoS (déni de service par expression régulière) : le
 * moteur JavaScript ne peut pas être interrompu pendant une recherche, et un
 * Worker (seul moyen de l'isoler) est interdit par la CSP (worker-src 'none').
 * La protection combine donc :
 *  1. une analyse statique qui BLOQUE les quantificateurs imbriqués, cause
 *     des explosions exponentielles (« (a+)+ »), et signale les motifs à
 *     risque polynomial (alternative répétée, quantificateurs adjacents) ;
 *  2. des limites de taille (motif, texte, nombre de correspondances) ;
 *  3. un budget de temps vérifié entre deux correspondances.
 * C'est une barrière heuristique : elle prévient les cas classiques, elle ne
 * prouve pas l'absence de risque.
 *
 * Logique pure, sans DOM.
 */
import { err, ok, type Result } from '../../lib/result';

export const MAX_PATTERN_LENGTH = 1000;
export const MAX_TEXT_LENGTH = 500_000;
export const MAX_MATCHES = 5000;
export const TIME_BUDGET_MS = 250;

export type RegexFlag = 'g' | 'i' | 'm';
export const REGEX_FLAGS: readonly RegexFlag[] = ['g', 'i', 'm'];

export function compile(pattern: string, flags: readonly RegexFlag[]): Result<RegExp> {
  if (pattern === '') return err('Saisissez une expression régulière.');
  if (pattern.length > MAX_PATTERN_LENGTH) return err(`Motif trop long (${MAX_PATTERN_LENGTH} caractères au maximum).`);
  const unique = [...new Set(flags)].filter((f) => REGEX_FLAGS.includes(f));
  try {
    return ok(new RegExp(pattern, unique.join('')));
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return err(`Expression invalide : ${detail}`);
  }
}

/* ------------------------------------------------------------------ */
/* Analyse statique anti-ReDoS                                         */
/* ------------------------------------------------------------------ */

export interface RedosReport {
  /** Constructions à risque exponentiel : exécution bloquée sauf confirmation explicite. */
  readonly blocking: readonly string[];
  /** Constructions à risque polynomial ou coûteuses : exécution permise, avec avertissement. */
  readonly warnings: readonly string[];
}

export const REDOS_NESTED = 'Quantificateurs imbriqués, par exemple (a+)+ ou (\\w+\\s?)* : sur une ligne qui ne correspond pas, le moteur essaie un nombre exponentiel de découpages (retour arrière catastrophique). Reformulez sans répéter un groupe qui contient déjà + ou *.';
export const REDOS_ALTERNATION = 'Alternative répétée, par exemple (a|ab)* : si deux branches peuvent commencer par le même texte, le temps de calcul peut exploser. Rendez les branches exclusives.';
export const REDOS_ADJACENT = 'Quantificateurs adjacents sur le même élément, par exemple \\d+\\d+ ou .*.* : coût polynomial sur les longues lignes. Un seul quantificateur suffit.';
export const REDOS_DOTSTAR = 'Trois « .* » ou plus : chaque « .* » supplémentaire multiplie les essais sur une ligne qui ne correspond pas. Préférez des classes précises comme [^ ]+ ou \\S+.';
export const REDOS_BACKREF = 'Référence arrière (\\1, \\k<nom>) : le moteur ne peut plus optimiser la recherche. À éviter sur de gros volumes.';

interface Frame {
  hasRepeat: boolean;
  hasAlternation: boolean;
  readonly start: number;
}

interface Atom {
  readonly text: string;
  readonly group: Frame | null;
}

const QUANTIFIER = /^(?:([*+?])|\{(\d+)(?:(,)(\d*))?\})\??/;

/** Longueur du préfixe d'un groupe : « (?: », « (?= », « (?<= », « (?<nom> »… */
function groupPrefixLength(pattern: string, at: number): number {
  if (pattern[at + 1] !== '?') return 1;
  const next = pattern[at + 2];
  if (next === ':' || next === '=' || next === '!') return 3;
  if (next === '<') {
    const after = pattern[at + 3];
    if (after === '=' || after === '!') return 4;
    const close = pattern.indexOf('>', at);
    return close === -1 ? 3 : close - at + 1;
  }
  return 2;
}

export function analyzeRedos(pattern: string): RedosReport {
  const blocking = new Set<string>();
  const warnings = new Set<string>();
  const root: Frame = { hasRepeat: false, hasAlternation: false, start: 0 };
  const stack: Frame[] = [root];
  const top = (): Frame => stack[stack.length - 1]!;
  let last: Atom | null = null;
  let previousRepeated: string | null = null;
  let dotStars = 0;

  const newAtom = (atom: Atom): void => {
    // L'atome précédent n'était pas quantifié : il sépare deux répétitions.
    if (last !== null) previousRepeated = null;
    last = atom;
  };

  let i = 0;
  while (i < pattern.length) {
    const ch = pattern[i]!;
    if (ch === '\\') {
      const next = pattern[i + 1] ?? '';
      if (/[1-9]/.test(next) || next === 'k') warnings.add(REDOS_BACKREF);
      newAtom({ text: pattern.slice(i, i + 2), group: null });
      i += 2;
      continue;
    }
    if (ch === '[') {
      let j = i + 1;
      if (pattern[j] === '^') j += 1;
      if (pattern[j] === ']') j += 1;
      while (j < pattern.length && pattern[j] !== ']') j += pattern[j] === '\\' ? 2 : 1;
      newAtom({ text: pattern.slice(i, j + 1), group: null });
      i = j + 1;
      continue;
    }
    if (ch === '(') {
      newAtom({ text: '(', group: null });
      last = null;
      previousRepeated = null;
      stack.push({ hasRepeat: false, hasAlternation: false, start: i });
      i += groupPrefixLength(pattern, i);
      continue;
    }
    if (ch === ')') {
      const frame = stack.length > 1 ? stack.pop()! : null;
      if (frame) {
        if (frame.hasRepeat) top().hasRepeat = true;
        last = { text: pattern.slice(frame.start, i + 1), group: frame };
        previousRepeated = null;
      }
      i += 1;
      continue;
    }
    if (ch === '|') {
      top().hasAlternation = true;
      last = null;
      previousRepeated = null;
      i += 1;
      continue;
    }
    const q = QUANTIFIER.exec(pattern.slice(i));
    if (q && last !== null) {
      const atom: Atom = last;
      const unbounded = q[1] === '*' || q[1] === '+' || (q[3] === ',' && q[4] === '');
      // Borne supérieure : {n,m} -> m ; {n} -> n. Au-delà de 10 répétitions, traité comme illimité.
      const upper = q[3] === ',' ? q[4] : q[2];
      const repeats = unbounded || (upper !== undefined && upper !== '' && Number(upper) > 10);
      if (repeats) {
        top().hasRepeat = true;
        if (atom.group?.hasRepeat) blocking.add(REDOS_NESTED);
        else if (atom.group?.hasAlternation) warnings.add(REDOS_ALTERNATION);
        if (previousRepeated !== null && previousRepeated === atom.text) warnings.add(REDOS_ADJACENT);
        if (atom.text === '.' && unbounded) dotStars += 1;
        previousRepeated = atom.text;
      } else {
        previousRepeated = null;
      }
      last = null;
      i += q[0].length;
      continue;
    }
    newAtom({ text: ch, group: null });
    i += 1;
  }
  if (dotStars >= 3) warnings.add(REDOS_DOTSTAR);
  return { blocking: [...blocking], warnings: [...warnings] };
}

/* ------------------------------------------------------------------ */
/* Exécution bornée                                                    */
/* ------------------------------------------------------------------ */

export interface MatchInfo {
  readonly index: number;
  readonly end: number;
  readonly text: string;
  /** Numéro de ligne (1 = première) du début de la correspondance. */
  readonly line: number;
  /** Groupes numérotés $1, $2… (undefined = groupe non participant). */
  readonly groups: readonly (string | undefined)[];
  readonly named: Readonly<Record<string, string | undefined>> | null;
}

export interface RunResult {
  readonly matches: readonly MatchInfo[];
  /** Nombre maximal de correspondances atteint. */
  readonly truncated: boolean;
  /** Budget de temps dépassé : résultats partiels. */
  readonly timedOut: boolean;
  readonly elapsedMs: number;
  readonly matchedLines: number;
  readonly totalLines: number;
}

export interface RunOptions {
  readonly maxMatches?: number;
  readonly budgetMs?: number;
  readonly now?: () => number;
}

export function lineStarts(text: string): number[] {
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) if (text.charCodeAt(i) === 10) starts.push(i + 1);
  return starts;
}

/** Numéro de ligne (1-indexé) par recherche dichotomique. */
export function lineOf(starts: readonly number[], index: number): number {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid]! <= index) lo = mid;
    else hi = mid - 1;
  }
  return lo + 1;
}

export function runRegex(re: RegExp, text: string, options: RunOptions = {}): RunResult {
  const maxMatches = options.maxMatches ?? MAX_MATCHES;
  const budget = options.budgetMs ?? TIME_BUDGET_MS;
  const now = options.now ?? (() => performance.now());
  const starts = lineStarts(text);
  const global = re.flags.includes('g');
  // Copie avec « g » pour itérer via lastIndex, sans modifier l'objet d'origine.
  const iterator = new RegExp(re.source, global ? re.flags : `${re.flags}g`);
  const matches: MatchInfo[] = [];
  const begin = now();
  let truncated = false;
  let timedOut = false;

  for (;;) {
    const m = iterator.exec(text);
    if (m === null) break;
    matches.push({
      index: m.index,
      end: m.index + m[0].length,
      text: m[0],
      line: lineOf(starts, m.index),
      groups: m.slice(1),
      named: m.groups ? { ...m.groups } : null,
    });
    // Correspondance vide : avancer d'un caractère pour ne pas boucler.
    if (m[0].length === 0) iterator.lastIndex += 1;
    if (!global) break;
    if (matches.length >= maxMatches) {
      truncated = true;
      break;
    }
    if (now() - begin > budget) {
      timedOut = true;
      break;
    }
  }
  return {
    matches,
    truncated,
    timedOut,
    elapsedMs: now() - begin,
    matchedLines: new Set(matches.map((m) => m.line)).size,
    totalLines: text === '' ? 0 : starts.length,
  };
}

/** Découpe le texte en segments alternés (hors correspondance / correspondance) pour un surlignage par <mark>. */
export function segments(text: string, matches: readonly MatchInfo[]): { readonly text: string; readonly match: boolean }[] {
  const out: { text: string; match: boolean }[] = [];
  let cursor = 0;
  for (const m of matches) {
    if (m.end <= cursor || m.end === m.index) continue;
    const start = Math.max(m.index, cursor);
    if (start > cursor) out.push({ text: text.slice(cursor, start), match: false });
    out.push({ text: text.slice(start, m.end), match: true });
    cursor = m.end;
  }
  if (cursor < text.length) out.push({ text: text.slice(cursor), match: false });
  return out;
}

/** Valeurs les plus fréquentes d'un groupe (ex. adresses IP des échecs SSH). */
export function topValues(matches: readonly MatchInfo[], group: number, limit = 10): { value: string; count: number }[] {
  const counts = new Map<string, number>();
  for (const m of matches) {
    const v = group === 0 ? m.text : m.groups[group - 1];
    if (v !== undefined) counts.set(v, (counts.get(v) ?? 0) + 1);
  }
  return [...counts.entries()]
    .map(([value, count]) => ({ value, count }))
    .sort((a, b) => b.count - a.count || a.value.localeCompare(b.value))
    .slice(0, limit);
}

/* ------------------------------------------------------------------ */
/* Équivalent grep                                                     */
/* ------------------------------------------------------------------ */

export interface GrepPattern {
  /** E : POSIX étendue (grep -E, partout) ; P : PCRE (grep -P, GNU uniquement). */
  readonly mode: 'E' | 'P';
  readonly pattern: string;
  readonly notes: readonly string[];
}

const OUTSIDE_CLASS: Readonly<Record<string, string>> = {
  d: '[0-9]', D: '[^0-9]', s: '[[:space:]]', S: '[^[:space:]]', w: '[[:alnum:]_]', W: '[^[:alnum:]_]', b: '\\b', B: '\\B',
};
const INSIDE_CLASS: Readonly<Record<string, string>> = { d: '0-9', s: '[:space:]', w: '[:alnum:]_' };
const PCRE_ONLY = 'Le motif utilise une syntaxe que grep -E ne connaît pas (assertion, \\t, \\x41, \\p{…}…) : commande proposée en grep -P (PCRE), disponible avec GNU grep mais pas avec BusyBox ni sous macOS.';

/**
 * Traduit une expression JavaScript en expression POSIX étendue (ERE). Si une
 * construction n'a pas d'équivalent, bascule sur grep -P. Refuse (sans
 * nettoyer) un motif contenant une apostrophe ou un caractère de contrôle :
 * la commande le place entre apostrophes, seule forme sans interprétation par
 * le shell (invariant 7).
 */
export function toGrep(pattern: string): Result<GrepPattern> {
  if (pattern.includes('\'')) {
    return err('Commande grep non générée : le motif contient une apostrophe, qui fermerait la chaîne entre apostrophes du shell. Remplacez-la par « . » ou par la classe [[:punct:]].');
  }
  if (/[\u0000-\u001f\u007f]/.test(pattern)) return err('Commande grep non générée : le motif contient un caractère de contrôle.');

  const notes = new Set<string>();
  let out = '';
  let inClass = false;
  let i = 0;
  const pcre = (): Result<GrepPattern> => ok({ mode: 'P', pattern, notes: [PCRE_ONLY] });

  while (i < pattern.length) {
    const ch = pattern[i]!;
    const next = pattern[i + 1] ?? '';
    if (ch === '\\') {
      if (inClass) {
        const mapped = INSIDE_CLASS[next];
        if (mapped !== undefined) out += mapped;
        else if (/[^A-Za-z0-9\]\\^-]/.test(next)) out += next; // ponctuation : le \ est littéral dans [] en POSIX
        else return pcre();
      } else {
        const mapped = OUTSIDE_CLASS[next];
        if (mapped !== undefined) out += mapped;
        else if (/[1-9]/.test(next)) {
          out += `\\${next}`;
          notes.add('Référence arrière : extension GNU de grep -E.');
        } else if (/[^A-Za-z0-9]/.test(next)) out += next === '/' ? '/' : `\\${next}`;
        else return pcre();
      }
      i += 2;
      continue;
    }
    if (inClass) {
      if (ch === ']') inClass = false;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === '[') {
      inClass = true;
      out += '[';
      i += 1;
      if (pattern[i] === '^') {
        out += '^';
        i += 1;
      }
      if (pattern[i] === ']') {
        out += ']';
        i += 1;
      }
      continue;
    }
    if (ch === '(' && next === '?') {
      const kind = pattern[i + 2];
      if (kind === ':') {
        out += '(';
        i += 3;
        continue;
      }
      if (kind === '<' && pattern[i + 3] !== '=' && pattern[i + 3] !== '!') {
        const close = pattern.indexOf('>', i);
        if (close === -1) return pcre();
        out += '(';
        notes.add('Groupe nommé converti en groupe numéroté (grep -E ne nomme pas les groupes).');
        i = close + 1;
        continue;
      }
      return pcre();
    }
    if ((ch === '*' || ch === '+' || ch === '?' || ch === '}') && next === '?') {
      out += ch;
      notes.add('Quantificateur paresseux (*?, +?) remplacé par sa version gourmande : sans effet sur les lignes sélectionnées, seul l\'extrait de grep -o peut s\'allonger.');
      i += 2;
      continue;
    }
    out += ch;
    i += 1;
  }
  if (/(^|[^\\])[\^$]/.test(pattern)) notes.add('grep lit le fichier ligne par ligne : ^ et $ y marquent toujours le début et la fin de LIGNE, comme avec le drapeau m.');
  return ok({ mode: 'E', pattern: out, notes: [...notes] });
}

export interface GrepCommands {
  readonly filter: string;
  readonly count: string;
  readonly notes: readonly string[];
}

const SAFE_FILE = /^\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/;

export function grepCommands(pattern: string, flags: readonly RegexFlag[], file: string): Result<GrepCommands> {
  if (!SAFE_FILE.test(file) || file.includes('..')) return err('Chemin de journal refusé.');
  const converted = toGrep(pattern);
  if (!converted.ok) return converted;
  const { mode, pattern: expr, notes } = converted.value;
  const i = flags.includes('i') ? 'i' : '';
  return ok({
    filter: `grep -${mode}${i} -e '${expr}' ${file}`,
    count: `grep -o${mode}${i} -e '${expr}' ${file} | sort | uniq -c | sort -rn | head`,
    notes,
  });
}
