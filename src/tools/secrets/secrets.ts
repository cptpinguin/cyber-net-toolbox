/**
 * Générateur de secrets et analyseur d'entropie.
 *
 * Aléa : exclusivement crypto.getRandomValues (Web Crypto, CSPRNG du
 * navigateur), jamais Math.random (invariant 6). Le tirage d'un indice
 * dans un alphabet de taille n utilise l'ÉCHANTILLONNAGE PAR REJET : un
 * simple « aléa % n » favoriserait les premiers symboles dès que 2^32 n'est
 * pas un multiple de n (biais modulo).
 *
 * Logique pure, sans DOM ; la source d'aléa est injectable pour les tests.
 */
import { bytesToBase64, bytesToBase64Url, bytesToHex } from '../../lib/bytes';
import type { Finding } from '../../lib/findings';
import { err, ok, type Result } from '../../lib/result';
import { WORDLIST } from './wordlist';

export interface RandomSource {
  /** Remplit le tableau d'octets ou d'entiers 32 bits aléatoires. */
  fill(array: Uint8Array<ArrayBuffer> | Uint32Array<ArrayBuffer>): void;
}

export const cryptoSource: RandomSource = {
  fill(array) {
    crypto.getRandomValues(array);
  },
};

const TWO_32 = 2 ** 32;

/** Entier uniforme dans [0, max[ sans biais modulo. */
export function randomBelow(max: number, source: RandomSource): number {
  if (!Number.isInteger(max) || max < 1 || max > TWO_32) throw new RangeError(`Borne invalide : ${max}`);
  // Plus grand multiple de max inférieur ou égal à 2^32 : on rejette au-delà.
  const limit = TWO_32 - (TWO_32 % max);
  const buffer = new Uint32Array(1);
  for (;;) {
    source.fill(buffer);
    const value = buffer[0]!;
    if (value < limit) return value % max;
  }
}

/* ------------------------------------------------------------------ */
/* Entropie                                                            */
/* ------------------------------------------------------------------ */

/** log2 d'un grand entier, précis au-delà de 2^53. */
export function log2BigInt(n: bigint): number {
  if (n <= 0n) return Number.NEGATIVE_INFINITY;
  const bits = n.toString(2).length;
  if (bits <= 53) return Math.log2(Number(n));
  const shift = BigInt(bits - 53);
  return Math.log2(Number(n >> shift)) + Number(shift);
}

/**
 * Nombre exact de mots de passe de longueur L contenant au moins un symbole
 * de chaque classe (inclusion-exclusion) :
 *   somme sur S sous-ensemble des classes de (-1)^|S| × (N − taille(S))^L
 */
export function countWithEveryClass(length: number, classSizes: readonly number[]): bigint {
  const total = classSizes.reduce((a, b) => a + b, 0);
  let count = 0n;
  for (let mask = 0; mask < 1 << classSizes.length; mask += 1) {
    let removed = 0;
    let parity = 0;
    classSizes.forEach((size, i) => {
      if (mask & (1 << i)) {
        removed += size;
        parity += 1;
      }
    });
    const term = BigInt(total - removed) ** BigInt(length);
    count += parity % 2 === 0 ? term : -term;
  }
  return count;
}

/* ------------------------------------------------------------------ */
/* Mots de passe                                                       */
/* ------------------------------------------------------------------ */

export const LOWER = 'abcdefghijklmnopqrstuvwxyz';
export const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
export const DIGITS = '0123456789';
/** Ponctuation ASCII SANS apostrophes, guillemets, barre oblique inverse, accent grave ni espace : collable sans échappement dans un shell ou un fichier de configuration. */
export const SYMBOLS = '!#$%&()*+,-./:;<=>?@[]^_{|}~';
/** Caractères faciles à confondre à la lecture : l/1/I/|, O/0/o, S/5, B/8, Z/2. */
export const AMBIGUOUS = 'Il1|O0oS5B8Z2';

export const PASSWORD_LENGTH = { min: 8, max: 128, default: 20 } as const;

export interface PasswordOptions {
  readonly length: number;
  readonly lower: boolean;
  readonly upper: boolean;
  readonly digits: boolean;
  readonly symbols: boolean;
  readonly excludeAmbiguous: boolean;
}

export function passwordClasses(options: PasswordOptions): string[] {
  const strip = (alphabet: string): string => (options.excludeAmbiguous ? [...alphabet].filter((ch) => !AMBIGUOUS.includes(ch)).join('') : alphabet);
  return [
    options.lower ? strip(LOWER) : '',
    options.upper ? strip(UPPER) : '',
    options.digits ? strip(DIGITS) : '',
    options.symbols ? strip(SYMBOLS) : '',
  ].filter((alphabet) => alphabet.length > 0);
}

export interface GeneratedSecret {
  readonly value: string;
  /** Entropie en bits : log2 du nombre de secrets possibles, tous équiprobables. */
  readonly bits: number;
  /** Explication du calcul, affichée telle quelle. */
  readonly formula: string;
}

const formatBits = (bits: number): string => bits.toLocaleString('fr-FR', { maximumFractionDigits: 1 });

/**
 * Tire chaque caractère uniformément ; si une classe choisie manque, tout le
 * mot de passe est retiré (rejet). Le résultat est uniforme parmi les mots
 * de passe qui contiennent chaque classe, et l'entropie est calculée sur ce
 * nombre exact.
 */
export function generatePassword(options: PasswordOptions, source: RandomSource = cryptoSource): Result<GeneratedSecret> {
  const { length } = options;
  if (!Number.isInteger(length) || length < PASSWORD_LENGTH.min || length > PASSWORD_LENGTH.max) {
    return err(`Longueur entre ${PASSWORD_LENGTH.min} et ${PASSWORD_LENGTH.max} caractères.`);
  }
  const classes = passwordClasses(options);
  if (classes.length === 0) return err('Cochez au moins un type de caractères.');
  const alphabet = classes.join('');
  let value = '';
  for (let attempt = 0; attempt < 1000; attempt += 1) {
    value = Array.from({ length }, () => alphabet[randomBelow(alphabet.length, source)]!).join('');
    if (classes.every((cls) => [...value].some((ch) => cls.includes(ch)))) break;
  }
  const bits = log2BigInt(countWithEveryClass(length, classes.map((c) => c.length)));
  return ok({
    value,
    bits,
    formula: `${length} caractères tirés parmi ${alphabet.length} symboles, au moins un de chaque type coché : ≈ ${formatBits(bits)} bits (le maximum théorique ${length} × log2(${alphabet.length}) vaut ${formatBits(length * Math.log2(alphabet.length))} bits).`,
  });
}

/* ------------------------------------------------------------------ */
/* Phrases de passe                                                    */
/* ------------------------------------------------------------------ */

export type Separator = '-' | ' ' | '.' | '_';
export const SEPARATORS: readonly Separator[] = ['-', ' ', '.', '_'];
export const PASSPHRASE_WORDS = { min: 4, max: 12, default: 6 } as const;

export interface PassphraseOptions {
  readonly words: number;
  readonly separator: Separator;
  readonly capitalize: boolean;
  /** Ajoute un chiffre aléatoire à un mot tiré au hasard (exigences « au moins un chiffre »). */
  readonly digit: boolean;
}

export function generatePassphrase(options: PassphraseOptions, source: RandomSource = cryptoSource, list: readonly string[] = WORDLIST): Result<GeneratedSecret> {
  const { words } = options;
  if (!Number.isInteger(words) || words < PASSPHRASE_WORDS.min || words > PASSPHRASE_WORDS.max) {
    return err(`Entre ${PASSPHRASE_WORDS.min} et ${PASSPHRASE_WORDS.max} mots.`);
  }
  const picked = Array.from({ length: words }, () => list[randomBelow(list.length, source)]!);
  const shaped = options.capitalize ? picked.map((w) => w.charAt(0).toUpperCase() + w.slice(1)) : picked;
  let bits = words * Math.log2(list.length);
  if (options.digit) {
    const at = randomBelow(words, source);
    shaped[at] = `${shaped[at]}${randomBelow(10, source)}`;
    bits += Math.log2(10) + Math.log2(words);
  }
  return ok({
    value: shaped.join(options.separator),
    bits,
    formula: `${words} mots tirés parmi ${list.length} : ${words} × log2(${list.length}) ≈ ${formatBits(words * Math.log2(list.length))} bits`
      + (options.digit ? ` ; chiffre (log2 10) placé sur un mot au hasard (log2 ${words}) : ≈ ${formatBits(bits)} bits au total.` : '.')
      + (options.capitalize ? ' Les majuscules initiales, prévisibles, n\'ajoutent aucun bit.' : ''),
  });
}

/* ------------------------------------------------------------------ */
/* Clés techniques et UUID                                             */
/* ------------------------------------------------------------------ */

export type KeyBits = 128 | 256 | 512;
export type KeyFormat = 'hex' | 'base64' | 'base64url';
export const KEY_BITS: readonly KeyBits[] = [128, 256, 512];
export const KEY_FORMATS: readonly KeyFormat[] = ['hex', 'base64', 'base64url'];

export function generateKey(bits: KeyBits, format: KeyFormat, source: RandomSource = cryptoSource): GeneratedSecret {
  const bytes = new Uint8Array(bits / 8);
  source.fill(bytes);
  const value = format === 'hex' ? bytesToHex(bytes) : format === 'base64' ? bytesToBase64(bytes) : bytesToBase64Url(bytes);
  return {
    value,
    bits,
    formula: `${bits / 8} octets aléatoires = ${bits} bits. L'encodage (${format}) change la longueur affichée (${value.length} caractères), pas l'entropie.`,
  };
}

const hex = (bytes: Uint8Array): string => bytesToHex(bytes);

export function formatUuid(bytes: Uint8Array): string {
  const h = hex(bytes);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/** UUID version 4 (RFC 9562, section 5.4) : 122 bits aléatoires, 6 bits fixés. */
export function uuidV4(source: RandomSource = cryptoSource): GeneratedSecret {
  const bytes = new Uint8Array(16);
  source.fill(bytes);
  bytes[6] = (bytes[6]! & 0x0f) | 0x40; // version 4 : 0100 dans les 4 bits de poids fort de l'octet 6
  bytes[8] = (bytes[8]! & 0x3f) | 0x80; // variante RFC : 10 dans les 2 bits de poids fort de l'octet 8
  return {
    value: formatUuid(bytes),
    bits: 122,
    formula: '128 bits dont 4 fixent la version (le « 4 » du troisième bloc) et 2 la variante (8, 9, a ou b en tête du quatrième bloc) : 122 bits aléatoires.',
  };
}

export interface UuidInfo {
  readonly normalized: string;
  readonly version: number;
  readonly variant: 'ncs' | 'rfc' | 'microsoft' | 'future';
  readonly special: 'nil' | 'max' | null;
  /** Date de création (versions 1, 6 et 7), en millisecondes depuis 1970. */
  readonly timestampMs: number | null;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
/** Écart entre l'époque grégorienne (15/10/1582) et l'époque Unix, en intervalles de 100 ns. */
const GREGORIAN_OFFSET = 122_192_928_000_000_000n;

export function inspectUuid(input: string): Result<UuidInfo> {
  const normalized = input.trim().toLowerCase().replace(/^urn:uuid:/, '').replace(/^\{(.*)\}$/, '$1');
  if (!UUID.test(normalized)) return err('Format attendu : 8-4-4-4-12 chiffres hexadécimaux, par exemple 123e4567-e89b-42d3-a456-426614174000.');
  const h = normalized.replace(/-/g, '');
  const special = /^0+$/.test(h) ? 'nil' : /^f+$/.test(h) ? 'max' : null;
  const version = Number.parseInt(h[12]!, 16);
  const v = Number.parseInt(h[16]!, 16);
  const variant = v < 8 ? 'ncs' : v < 12 ? 'rfc' : v < 14 ? 'microsoft' : 'future';
  let timestampMs: number | null = null;
  if (variant === 'rfc' && special === null) {
    if (version === 7) timestampMs = Number.parseInt(h.slice(0, 12), 16);
    if (version === 1 || version === 6) {
      const ticks = version === 1
        ? BigInt(`0x${h.slice(13, 16)}${h.slice(8, 12)}${h.slice(0, 8)}`)
        : BigInt(`0x${h.slice(0, 12)}${h.slice(13, 16)}`);
      timestampMs = Number((ticks - GREGORIAN_OFFSET) / 10_000n);
    }
  }
  return ok({ normalized, version, variant, special, timestampMs });
}

/* ------------------------------------------------------------------ */
/* Analyse d'un mot de passe saisi                                     */
/* ------------------------------------------------------------------ */

export type StrengthLevel = 'tres-faible' | 'faible' | 'moyen' | 'fort';

export const STRENGTH_LABEL: Readonly<Record<StrengthLevel, string>> = {
  'tres-faible': 'Très faible',
  faible: 'Faible',
  moyen: 'Moyen',
  fort: 'Fort',
};

/** Repères de force en bits (guide ANSSI 2021 sur les mots de passe). */
export const STRENGTH_THRESHOLDS = { faible: 65, moyen: 80, fort: 100 } as const;

export function strengthOf(bits: number): StrengthLevel {
  if (bits >= STRENGTH_THRESHOLDS.fort) return 'fort';
  if (bits >= STRENGTH_THRESHOLDS.moyen) return 'moyen';
  if (bits >= STRENGTH_THRESHOLDS.faible) return 'faible';
  return 'tres-faible';
}

/** Quelques mots de passe parmi les plus répandus dans les fuites publiques. */
const COMMON = new Set([
  '123456', '123456789', '12345678', '1234567890', '111111', '000000', '123123', '654321', 'password', 'password1',
  'motdepasse', 'azerty', 'azertyuiop', 'qwerty', 'qwertyuiop', 'abc123', 'admin', 'administrateur', 'root', 'toor',
  'bonjour', 'soleil', 'doudou', 'loulou', 'chouchou', 'marseille', 'iloveyou', 'jetaime', 'welcome', 'letmein',
  'football', 'dragon', 'monkey', 'master', 'secret', 'changeme', 'passw0rd', 'p@ssw0rd', 'test', 'user',
]);

const KEYBOARD_ROWS = ['azertyuiop', 'qsdfghjklm', 'wxcvbn', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm', '1234567890'];

export interface PasswordAnalysis {
  readonly length: number;
  readonly pool: number;
  readonly classes: readonly string[];
  /** Entropie maximale théorique : longueur × log2(taille de l'alphabet). */
  readonly bits: number;
  readonly level: StrengthLevel;
  readonly findings: readonly Finding[];
}

function hasSequence(text: string, minimum = 4): boolean {
  const lower = text.toLowerCase();
  for (let i = 0; i + minimum <= lower.length; i += 1) {
    const chunk = lower.slice(i, i + minimum);
    let ascending = true;
    let descending = true;
    for (let j = 1; j < chunk.length; j += 1) {
      const delta = chunk.charCodeAt(j) - chunk.charCodeAt(j - 1);
      if (delta !== 1) ascending = false;
      if (delta !== -1) descending = false;
    }
    if (ascending || descending) return true;
    if (KEYBOARD_ROWS.some((row) => row.includes(chunk))) return true;
  }
  return false;
}

export function analyzePassword(password: string): PasswordAnalysis {
  const chars = [...password];
  const classes: string[] = [];
  let pool = 0;
  if (chars.some((c) => /[a-z]/.test(c))) { pool += 26; classes.push('minuscules'); }
  if (chars.some((c) => /[A-Z]/.test(c))) { pool += 26; classes.push('majuscules'); }
  if (chars.some((c) => /[0-9]/.test(c))) { pool += 10; classes.push('chiffres'); }
  if (chars.some((c) => /[\x20-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]/.test(c))) { pool += 33; classes.push('symboles'); }
  if (chars.some((c) => c.codePointAt(0)! > 0x7e)) { pool += 100; classes.push('accents et autres'); }
  const bits = chars.length === 0 || pool === 0 ? 0 : chars.length * Math.log2(pool);
  let level = strengthOf(bits);
  const findings: Finding[] = [];
  const lower = password.toLowerCase();
  const weaken = (to: StrengthLevel): void => {
    const order: StrengthLevel[] = ['tres-faible', 'faible', 'moyen', 'fort'];
    if (order.indexOf(to) < order.indexOf(level)) level = to;
  };

  if (chars.length === 0) return { length: 0, pool: 0, classes, bits: 0, level: 'tres-faible', findings };
  if (COMMON.has(lower) || COMMON.has(lower.replace(/[0-9!.]+$/, ''))) {
    findings.push({ severity: 'danger', title: 'Mot de passe parmi les plus courants', detail: 'Il figure en tête des listes testées en premier par les attaquants : il tombe en quelques secondes, quelle que soit sa longueur.' });
    weaken('tres-faible');
  }
  if (/(.)\1{2,}/u.test(password)) {
    findings.push({ severity: 'warning', title: 'Caractère répété trois fois ou plus', detail: 'Une répétition est l\'un des premiers motifs essayés par les outils de cassage.' });
    weaken('faible');
  }
  if (hasSequence(password)) {
    findings.push({ severity: 'warning', title: 'Suite prévisible (abcd, 1234, azer…)', detail: 'Suites alphabétiques, numériques ou de clavier : leur entropie réelle est quasi nulle.' });
    weaken('faible');
  }
  if (/(19|20)\d{2}/.test(password)) {
    findings.push({ severity: 'info', title: 'Contient une année', detail: 'Une date (naissance, embauche) se devine souvent à partir des réseaux sociaux.' });
  }
  if (/^[0-9]+$/.test(password)) {
    findings.push({ severity: 'warning', title: 'Uniquement des chiffres', detail: 'Alphabet de 10 symboles : chaque caractère n\'apporte que 3,3 bits.' });
  }
  findings.push({
    severity: 'info',
    title: 'Estimation théorique maximale',
    detail: 'Le calcul suppose que chaque caractère a été tiré au hasard. Un mot de passe choisi par un humain (mot du dictionnaire, prénom, substitution a vers @) en a bien moins : seul un secret GÉNÉRÉ atteint cette valeur.',
  });
  return { length: chars.length, pool, classes, bits, level, findings };
}
