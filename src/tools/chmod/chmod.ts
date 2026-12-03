/**
 * Permissions POSIX : mode sur 12 bits (chmod(1), chmod(2), inode(7)).
 *
 *   bits 11..9 : SUID (4), SGID (2), sticky (1)
 *   bits  8..6 : propriétaire (u) r w x
 *   bits  5..3 : groupe (g)       r w x
 *   bits  2..0 : autres (o)       r w x
 *
 * Logique pure, sans DOM. Les opérations bit à bit se terminent par `>>> 0`
 * (entier non signé), comme pour IPv4 (invariant 5).
 */
import type { Finding } from '../../lib/findings';
import { err, ok, quote, type Result } from '../../lib/result';

export const MODE_MAX = 0o7777;
export const SUID = 0o4000;
export const SGID = 0o2000;
export const STICKY = 0o1000;

export type Who = 'u' | 'g' | 'o';
export type Perm = 'r' | 'w' | 'x';
export type Special = 'suid' | 'sgid' | 'sticky';

export const WHO: readonly Who[] = ['u', 'g', 'o'];
export const PERMS: readonly Perm[] = ['r', 'w', 'x'];
export const SPECIALS: readonly Special[] = ['suid', 'sgid', 'sticky'];

const WHO_SHIFT: Readonly<Record<Who, number>> = { u: 6, g: 3, o: 0 };
const PERM_VALUE: Readonly<Record<Perm, number>> = { r: 4, w: 2, x: 1 };
const SPECIAL_BIT: Readonly<Record<Special, number>> = { suid: SUID, sgid: SGID, sticky: STICKY };

export function permBit(who: Who, perm: Perm): number {
  return (PERM_VALUE[perm] << WHO_SHIFT[who]) >>> 0;
}

export function specialBit(special: Special): number {
  return SPECIAL_BIT[special];
}

export function hasBit(mode: number, bit: number): boolean {
  return ((mode & bit) >>> 0) !== 0;
}

export function withBit(mode: number, bit: number, on: boolean): number {
  return (on ? (mode | bit) : (mode & ~bit)) >>> 0 & MODE_MAX;
}

/** Chiffre octal (0-7) d'une classe : u, g ou o. */
export function digitOf(mode: number, who: Who): number {
  return (mode >>> WHO_SHIFT[who]) & 0o7;
}

/* ------------------------------------------------------------------ */
/* Notation octale                                                     */
/* ------------------------------------------------------------------ */

/**
 * « 755 », « 0755 », « 4755 », « 0o755 ». 1 à 4 chiffres octaux : comme
 * chmod, un nombre court est complété à gauche par des zéros (« 7 » = 0007).
 */
export function parseOctal(input: string): Result<number> {
  const text = input.trim().replace(/^0o/i, '');
  if (text === '') return err('Saisissez un mode octal, par exemple 755 ou 0644.');
  if (!/^[0-7]+$/.test(text)) {
    return err(`${quote(input)} n'est pas octal : seuls les chiffres 0 à 7 sont permis (8 et 9 n'existent pas en base 8).`);
  }
  if (text.length > 4) return err(`${quote(input)} : 4 chiffres au maximum (spéciaux, propriétaire, groupe, autres).`);
  return ok(Number.parseInt(text, 8) & MODE_MAX);
}

/** Toujours 4 chiffres : « 0755 ». */
export function toOctal(mode: number): string {
  return (mode & MODE_MAX).toString(8).padStart(4, '0');
}

/* ------------------------------------------------------------------ */
/* Notation symbolique (affichage de ls -l)                            */
/* ------------------------------------------------------------------ */

/**
 * « rwxr-xr-x » ; un bit spécial remplace le x de sa classe :
 * s / S (SUID sur u, SGID sur g), t / T (sticky sur o). Minuscule = x présent.
 */
export function toSymbolic(mode: number): string {
  let out = '';
  for (const who of WHO) {
    const digit = digitOf(mode, who);
    out += digit & 4 ? 'r' : '-';
    out += digit & 2 ? 'w' : '-';
    const exec = (digit & 1) !== 0;
    const special = who === 'u' ? hasBit(mode, SUID) : who === 'g' ? hasBit(mode, SGID) : hasBit(mode, STICKY);
    const mark = who === 'o' ? 't' : 's';
    out += special ? (exec ? mark : mark.toUpperCase()) : exec ? 'x' : '-';
  }
  return out;
}

const FILE_TYPES = '-dlcbps';

/**
 * Accepte 9 caractères (« rwxr-xr-x ») ou 10 avec le type en tête, tel
 * qu'affiché par ls -l (« -rwxr-xr-x », « drwxrwxrwt »). Un « + » ou « . »
 * final (ACL, contexte SELinux) est toléré et ignoré.
 */
export function parseSymbolic(input: string): Result<number> {
  let text = input.trim().replace(/[+.@]$/, '');
  if (text.length === 10 && FILE_TYPES.includes(text[0]!)) text = text.slice(1);
  if (text.length !== 9) {
    return err(`${quote(input)} : 9 caractères attendus (rwxr-xr-x), ou 10 avec le type de fichier en tête (-rwxr-xr-x).`);
  }
  let mode = 0;
  for (const [index, who] of WHO.entries()) {
    const chunk = text.slice(index * 3, index * 3 + 3);
    const [r, w, x] = [chunk[0]!, chunk[1]!, chunk[2]!];
    if (r !== 'r' && r !== '-') return err(`Position ${index * 3 + 1} : « r » ou « - » attendu, « ${r} » reçu.`);
    if (w !== 'w' && w !== '-') return err(`Position ${index * 3 + 2} : « w » ou « - » attendu, « ${w} » reçu.`);
    const allowed = who === 'o' ? 'xtT-' : 'xsS-';
    if (!allowed.includes(x)) {
      return err(`Position ${index * 3 + 3} : ${who === 'o' ? '« x », « t », « T »' : '« x », « s », « S »'} ou « - » attendu, « ${x} » reçu.`);
    }
    if (r === 'r') mode |= permBit(who, 'r');
    if (w === 'w') mode |= permBit(who, 'w');
    if (x === 'x' || x === 's' || x === 't') mode |= permBit(who, 'x');
    if (x === 's' || x === 'S') mode |= who === 'u' ? SUID : SGID;
    if (x === 't' || x === 'T') mode |= STICKY;
  }
  return ok(mode >>> 0);
}

/* ------------------------------------------------------------------ */
/* Commandes chmod                                                     */
/* ------------------------------------------------------------------ */

/** Forme symbolique « absolue » pour chmod : « u=rwx,g=rx,o=rx » (+ s / t). */
export function toChmodSymbolic(mode: number): string {
  return WHO.map((who) => {
    const digit = digitOf(mode, who);
    let perms = `${digit & 4 ? 'r' : ''}${digit & 2 ? 'w' : ''}${digit & 1 ? 'x' : ''}`;
    if (who === 'u' && hasBit(mode, SUID)) perms += 's';
    if (who === 'g' && hasBit(mode, SGID)) perms += 's';
    if (who === 'o' && hasBit(mode, STICKY)) perms += 't';
    return `${who}=${perms}`;
  }).join(',');
}

/** Chemin cité dans une commande : liste blanche stricte, refus plutôt que nettoyage (invariant 7). */
const SAFE_PATH = /^(?:~\/|\.\/|\/)?[A-Za-z0-9._@+-]+(?:\/[A-Za-z0-9._@+-]+)*\/?$/;
export const PATH_MAX_LENGTH = 200;

export function validatePath(input: string): Result<string> {
  const path = input.trim();
  if (path === '') return err('Indiquez un fichier ou un répertoire cible.');
  if (path.length > PATH_MAX_LENGTH) return err(`Chemin trop long (${PATH_MAX_LENGTH} caractères au maximum).`);
  if (!SAFE_PATH.test(path) || path.startsWith('-')) {
    return err(`Chemin refusé ${quote(path)} : lettres non accentuées, chiffres et . _ - @ + / uniquement, sans espace ni caractère interprété par le shell. Pour un nom complexe, adaptez la commande à la main.`);
  }
  return ok(path);
}

export interface ChmodCommands {
  readonly octal: string;
  readonly symbolic: string;
  readonly verify: string;
}

export function chmodCommands(mode: number, path: string, recursive: boolean): Result<ChmodCommands> {
  const target = validatePath(path);
  if (!target.ok) return target;
  const r = recursive ? ' -R' : '';
  return ok({
    octal: `chmod${r} ${toOctal(mode)} -- ${target.value}`,
    symbolic: `chmod${r} ${toChmodSymbolic(mode)} -- ${target.value}`,
    verify: `stat -c '%a %A %U:%G %n' -- ${target.value}`,
  });
}

/* ------------------------------------------------------------------ */
/* umask                                                               */
/* ------------------------------------------------------------------ */

export function parseUmask(input: string): Result<number> {
  const parsed = parseOctal(input);
  if (!parsed.ok) return parsed;
  if (parsed.value > 0o777) return err('Un umask ne masque que les droits rwx (0000 à 0777) : le premier chiffre doit valoir 0.');
  return parsed;
}

export interface UmaskResult {
  readonly umask: number;
  /** Mode par défaut d'un nouveau fichier : 0666 ET NON umask. */
  readonly file: number;
  /** Mode par défaut d'un nouveau répertoire : 0777 ET NON umask. */
  readonly directory: number;
  /** Résultat de la soustraction naïve chiffre par chiffre, quand elle diffère du vrai calcul. */
  readonly naiveFile: number | null;
}

/**
 * Le noyau applique « mode demandé ET NON umask ». La règle scolaire
 * « 666 − umask » ne marche que si chaque chiffre du umask est inclus dans
 * le chiffre correspondant de 666 (ex. umask 033 : 666 − 033 = 633, faux ;
 * le vrai résultat est 644, car on ne retire pas un x absent).
 */
export function applyUmask(umask: number): UmaskResult {
  const mask = umask & 0o777;
  const file = (0o666 & ~mask) >>> 0;
  const directory = (0o777 & ~mask) >>> 0;
  const naive = WHO.every((who) => digitOf(mask, who) <= digitOf(0o666, who))
    ? WHO.reduce((acc, who) => acc + ((digitOf(0o666, who) - digitOf(mask, who)) << WHO_SHIFT[who]), 0)
    : null;
  return { umask: mask, file, directory, naiveFile: naive === null || naive === file ? null : naive };
}

/* ------------------------------------------------------------------ */
/* Constats de sécurité                                                */
/* ------------------------------------------------------------------ */

export function analyzeMode(mode: number): Finding[] {
  const findings: Finding[] = [];
  const u = digitOf(mode, 'u');
  const g = digitOf(mode, 'g');
  const o = digitOf(mode, 'o');
  const worldWritable = (o & 2) !== 0;
  const sticky = hasBit(mode, STICKY);

  if ((mode & 0o777) === 0o777 && !sticky) {
    findings.push({
      severity: 'danger',
      title: '777 : lecture, écriture et exécution pour tout le monde',
      detail: 'N\'importe quel compte du système peut modifier ou remplacer ce contenu. Ce n\'est jamais la bonne correction à un « Permission denied » : identifiez qui doit accéder (propriétaire, groupe) et accordez le strict nécessaire.',
    });
  } else if (worldWritable && !sticky) {
    findings.push({
      severity: 'danger',
      title: 'Écriture autorisée aux « autres »',
      detail: 'Tout utilisateur local peut modifier ce fichier, ou créer, renommer et supprimer des entrées dans ce répertoire. Retirez o+w (chmod o-w).',
    });
  }
  if (worldWritable && sticky) {
    findings.push({
      severity: 'ok',
      title: 'Répertoire partagé protégé par le sticky bit',
      detail: 'Tout le monde peut créer des fichiers, mais seul leur propriétaire (ou root) peut les supprimer ou les renommer : c\'est le mode de /tmp (1777).',
    });
  }
  if (hasBit(mode, SUID)) {
    findings.push({
      severity: (u & 1) === 0 ? 'warning' : 'danger',
      title: (u & 1) === 0 ? 'SUID sans droit d\'exécution (S majuscule)' : 'SUID : le programme s\'exécute avec l\'identité de son propriétaire',
      detail: (u & 1) === 0
        ? 'Sans x pour le propriétaire, le bit SUID n\'a aucun effet : c\'est presque toujours une erreur de saisie.'
        : 'Si le propriétaire est root, toute faille du programme donne les droits root à un simple utilisateur. Réservez SUID à des binaires système audités (passwd, sudo) et recensez-les : find / -xdev -perm -4000 -type f.',
    });
  }
  if (hasBit(mode, SGID)) {
    findings.push({
      severity: 'warning',
      title: (g & 1) === 0 ? 'SGID sans exécution pour le groupe (S majuscule)' : 'SGID actif',
      detail: 'Sur un exécutable, il s\'exécute avec le groupe du fichier : à auditer comme SUID. Sur un répertoire, les nouveaux fichiers héritent du groupe du répertoire : c\'est l\'usage légitime pour un dossier de projet partagé.',
    });
  }
  const groupWritable = (g & 2) !== 0;
  if (sticky && !worldWritable && groupWritable) {
    findings.push({
      severity: 'ok',
      title: 'Répertoire d\'équipe protégé par le sticky bit',
      detail: 'Les membres du groupe peuvent créer des fichiers, mais chacun ne peut supprimer ou renommer que les siens (le propriétaire du répertoire et root exceptés).',
    });
  }
  if (sticky && !worldWritable && !groupWritable) {
    findings.push({
      severity: 'info',
      title: 'Sticky bit sans écriture pour le groupe ni les autres',
      detail: 'Le sticky bit n\'a d\'utilité que sur un répertoire où plusieurs comptes peuvent écrire. Sur un fichier, Linux l\'ignore.',
    });
  }
  if (g > u || o > u) {
    findings.push({
      severity: 'warning',
      title: 'Le propriétaire a moins de droits que le groupe ou les autres',
      detail: 'Linux applique UNE seule classe : la plus spécifique. Le propriétaire est donc limité à ses propres droits même si « autres » en a davantage. Configuration presque toujours involontaire.',
    });
  }
  if ((mode & 0o777) === 0) {
    findings.push({
      severity: 'info',
      title: 'Aucun droit (000)',
      detail: 'Seul root peut encore accéder au contenu (root ignore les droits rwx, sauf l\'exécution).',
    });
  }
  if ((mode & 0o077) === 0 && (mode & 0o777) !== 0) {
    findings.push({
      severity: 'ok',
      title: 'Accès réservé au propriétaire',
      detail: 'Mode adapté aux secrets : clé privée SSH (600), répertoire ~/.ssh (700), fichier de mots de passe.',
    });
  }
  if (findings.length === 0) {
    findings.push({ severity: 'ok', title: 'Aucun droit dangereux détecté', detail: 'Ni écriture pour les autres, ni bit spécial.' });
  }
  return findings;
}

export function analyzeUmask(umask: number): Finding[] {
  const o = digitOf(umask, 'o');
  const g = digitOf(umask, 'g');
  if ((o & 2) === 0) {
    return [{
      severity: 'danger',
      title: 'Ce umask laisse l\'écriture aux autres',
      detail: 'Chaque nouveau fichier sera modifiable par tous les comptes. Un umask doit au minimum retirer w aux autres (chiffre de droite à 2 ou plus).',
    }];
  }
  if ((o & 7) === 7 && (g & 7) === 7) {
    return [{ severity: 'ok', title: 'Umask strict (077)', detail: 'Fichiers et répertoires privés : recommandé pour root et les comptes d\'administration.' }];
  }
  if ((o & 7) === 7) {
    return [{ severity: 'ok', title: 'Umask restrictif pour les autres (027 ou proche)', detail: 'Les « autres » n\'ont aucun accès : valeur recommandée par l\'ANSSI pour un serveur.' }];
  }
  if ((g & 2) === 0) {
    return [{
      severity: 'info',
      title: 'Écriture autorisée au groupe (umask 002)',
      detail: 'Pertinent seulement avec un groupe privé par utilisateur (usage Debian/Ubuntu) ou un répertoire de projet partagé.',
    }];
  }
  return [{ severity: 'info', title: 'Umask courant (022)', detail: 'Tout le monde peut lire les nouveaux fichiers. Sur un serveur, préférez 027.' }];
}
