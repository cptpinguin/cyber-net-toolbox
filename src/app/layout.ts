/**
 * Espace de travail : barre latérale rétractable et écran scindé (Split View).
 * Logique pure, sans DOM, testée en environnement node (layout.test.ts).
 *
 * Modèle : deux positions, gauche et droite. La gauche est le panneau
 * principal, toujours synchronisé avec l'URL (#/<outil>). La droite n'est
 * affichée qu'en mode scindé ; hors de ce mode, elle mémorise l'outil compagnon
 * à réafficher.
 *
 * INVARIANT : left !== right. Un outil n'est jamais monté deux fois, ce qui
 * garantit l'unicité des identifiants DOM de ses champs. Demander dans un
 * panneau l'outil de l'autre panneau ÉCHANGE les deux panneaux.
 */

export type PaneSide = 'left' | 'right';

export interface Workspace<T extends string> {
  readonly split: boolean;
  readonly left: T;
  readonly right: T;
  /** Largeur du panneau gauche, en pourcentage entier (RATIO_MIN à RATIO_MAX). */
  readonly ratio: number;
}

export const RATIO_MIN = 25;
export const RATIO_MAX = 75;
export const RATIO_DEFAULT = 50;
/** Pas des flèches du clavier sur le séparateur. */
export const RATIO_KEY_STEP = 5;

/** Toutes les valeurs de ratio possibles : chacune a sa règle CSS (data-ratio). */
export const RATIO_VALUES: readonly number[] = Array.from({ length: RATIO_MAX - RATIO_MIN + 1 }, (_, i) => RATIO_MIN + i);

export function clampRatio(value: number): number {
  if (!Number.isFinite(value)) return RATIO_DEFAULT;
  return Math.min(RATIO_MAX, Math.max(RATIO_MIN, Math.round(value)));
}

/** Ratio correspondant à la position horizontale du pointeur dans l'espace de travail. */
export function ratioFromPointer(clientX: number, areaLeft: number, areaWidth: number): number {
  if (!(areaWidth > 0)) return RATIO_DEFAULT;
  return clampRatio(((clientX - areaLeft) / areaWidth) * 100);
}

/** Motif WAI-ARIA « window splitter » : flèches, Origine, Fin, Entrée (50/50). */
export function ratioFromKey(current: number, key: string): number | null {
  switch (key) {
    case 'ArrowLeft': return clampRatio(current - RATIO_KEY_STEP);
    case 'ArrowRight': return clampRatio(current + RATIO_KEY_STEP);
    case 'Home': return RATIO_MIN;
    case 'End': return RATIO_MAX;
    case 'Enter': return RATIO_DEFAULT;
    default: return null;
  }
}

export const otherSide = (side: PaneSide): PaneSide => (side === 'left' ? 'right' : 'left');

/* ------------------------------------------------------------------ */
/* Transitions d'état                                                  */
/* ------------------------------------------------------------------ */

export function swapPanes<T extends string>(ws: Workspace<T>): Workspace<T> {
  return { ...ws, left: ws.right, right: ws.left };
}

/** Ouvre `id` à gauche (URL, barre latérale, raccourcis). Échange si `id` est à droite. */
export function openLeft<T extends string>(ws: Workspace<T>, id: T): Workspace<T> {
  if (id === ws.left) return ws;
  if (id === ws.right) return swapPanes(ws);
  return { ...ws, left: id };
}

/** Ouvre `id` à droite (menu du panneau droit). Échange si `id` est à gauche. */
export function openRight<T extends string>(ws: Workspace<T>, id: T): Workspace<T> {
  if (id === ws.right) return ws;
  if (id === ws.left) return swapPanes(ws);
  return { ...ws, right: id };
}

export function openIn<T extends string>(ws: Workspace<T>, side: PaneSide, id: T): Workspace<T> {
  return side === 'left' ? openLeft(ws, id) : openRight(ws, id);
}

export function toggleSplit<T extends string>(ws: Workspace<T>): Workspace<T> {
  return { ...ws, split: !ws.split };
}

/** Bouton « Fermer » d'un panneau : l'autre panneau reste seul, à gauche. */
export function closePane<T extends string>(ws: Workspace<T>, side: PaneSide): Workspace<T> {
  if (!ws.split) return ws;
  return side === 'left' ? { ...swapPanes(ws), split: false } : { ...ws, split: false };
}

export function setRatio<T extends string>(ws: Workspace<T>, ratio: number): Workspace<T> {
  const next = clampRatio(ratio);
  return next === ws.ratio ? ws : { ...ws, ratio: next };
}

/**
 * Aide contextuelle synchronisée : en mode scindé, l'aide demandée depuis un
 * panneau s'ouvre dans l'AUTRE panneau ; l'outil en cours reste en place.
 * Hors mode scindé, la documentation remplace l'outil (comportement historique).
 */
export function placeHelp<T extends string>(ws: Workspace<T>, from: PaneSide, docs: T): Workspace<T> {
  if (!ws.split) return openLeft(ws, docs);
  const current = from === 'left' ? ws.left : ws.right;
  // Garde-fou : un panneau qui affiche déjà la documentation ne propose pas d'aide.
  if (current === docs) return ws;
  return openIn(ws, otherSide(from), docs);
}

/**
 * Touche « ? » : ouvre la documentation. En mode scindé, si elle n'est
 * affichée nulle part, elle s'ouvre dans le panneau opposé au panneau actif.
 */
export function placeDocs<T extends string>(ws: Workspace<T>, active: PaneSide, docs: T): Workspace<T> {
  if (!ws.split) return openLeft(ws, docs);
  if (ws.left === docs || ws.right === docs) return ws;
  return openIn(ws, otherSide(active), docs);
}

/** Compagnon par défaut à l'ouverture du mode scindé : la documentation, sinon le premier outil. */
export function defaultCompanion<T extends string>(left: T, docs: T, known: readonly T[]): T {
  if (left !== docs) return docs;
  return known.find((id) => id !== left) ?? left;
}

/* ------------------------------------------------------------------ */
/* Réconciliation avec les panneaux montés                             */
/* ------------------------------------------------------------------ */

export interface PanePlan {
  /** Échanger les deux panneaux DOM (sans remontage : la saisie est conservée). */
  readonly swap: boolean;
  readonly mountLeft: boolean;
  readonly mountRight: boolean;
  readonly unmountRight: boolean;
}

/**
 * Calcule le minimum d'opérations pour passer des outils montés (`current`)
 * aux outils voulus (`desired`, null = panneau droit masqué). Un outil déjà
 * monté est déplacé plutôt que remonté.
 */
export function planPanes<T extends string>(
  current: readonly [T | null, T | null],
  desired: readonly [T, T | null],
): PanePlan {
  const [curLeft, curRight] = current;
  const [wantLeft, wantRight] = desired;
  const swap = curLeft !== wantLeft && (
    (curRight !== null && curRight === wantLeft)
    || (curLeft !== null && curLeft === wantRight)
  );
  const left = swap ? curRight : curLeft;
  const right = swap ? curLeft : curRight;
  return {
    swap,
    mountLeft: left !== wantLeft,
    mountRight: wantRight !== null && right !== wantRight,
    unmountRight: wantRight === null && right !== null,
  };
}

/* ------------------------------------------------------------------ */
/* Persistance (sessionStorage) : format compact, relu strictement      */
/* ------------------------------------------------------------------ */

export type SidebarState = 'expanded' | 'collapsed';

export function parseSidebar(raw: string | null): SidebarState {
  return raw === 'collapsed' ? 'collapsed' : 'expanded';
}

/** « 1|docs|50 » : mode scindé, outil compagnon, ratio. Aucune saisie utilisateur. */
export function serializeSplit<T extends string>(ws: Workspace<T>): string {
  return `${ws.split ? 1 : 0}|${ws.right}|${ws.ratio}`;
}

const SPLIT_FORMAT = /^([01])\|([a-z]{1,16})\|(\d{2})$/;

/**
 * Relit l'état mémorisé. Le stockage est une donnée NON fiable (modifiable
 * depuis la console ou par une extension) : tout écart au format, outil
 * inconnu ou ratio hors bornes donne l'état par défaut.
 */
export function parseSplit<T extends string>(
  raw: string | null,
  known: readonly T[],
  left: T,
  docs: T,
): Workspace<T> {
  const fallback: Workspace<T> = { split: false, left, right: defaultCompanion(left, docs, known), ratio: RATIO_DEFAULT };
  const match = raw === null ? null : SPLIT_FORMAT.exec(raw);
  if (!match) return fallback;
  const right = known.find((id) => id === match[2]);
  const ratio = Number(match[3]);
  if (right === undefined || right === left || ratio < RATIO_MIN || ratio > RATIO_MAX) return fallback;
  return { split: match[1] === '1', left, right, ratio };
}

/** Accès au stockage protégé : il peut lever une exception (cookies bloqués, quota). */
export interface KeyValueStore {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

export function safeRead(store: KeyValueStore | null, key: string): string | null {
  try {
    return store?.getItem(key) ?? null;
  } catch {
    return null;
  }
}

export function safeWrite(store: KeyValueStore | null, key: string, value: string): void {
  try {
    store?.setItem(key, value);
  } catch {
    // Préférence d'affichage non essentielle : l'échec est sans conséquence.
  }
}
