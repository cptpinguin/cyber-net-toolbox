/**
 * Raccourcis clavier globaux.
 *
 * Choix de conception :
 *  - touches SANS modificateur, hors champ de saisie : Alt+1..9 est réservé
 *    au changement d'onglet par Firefox et Chromium sous Linux ;
 *  - les 12 modules correspondent aux 12 touches de la rangée du haut
 *    (1…9, 0, puis les deux touches à droite du 0 : « - » et « = » en QWERTY,
 *    « ) » et « = » en AZERTY). Détection par `event.code` (touche physique)
 *    et non `event.key` : en AZERTY, la touche « 1 » produit « & » sans Maj ;
 *  - « ? », « / », « b » et « s » sont lus via `event.key` (caractère produit,
 *    quelle que soit la disposition) et testés AVANT les touches physiques :
 *    sur certaines dispositions (QWERTZ), « ? » se trouve sur la touche Minus ;
 *  - « / » place le focus sur le premier champ de l'outil actif ; Échap quitte
 *    le champ ; « ? » ouvre la documentation ; « b » plie ou déplie la barre
 *    latérale ; « s » active ou quitte l'écran scindé.
 */
export type ShortcutAction =
  | { readonly kind: 'tool'; readonly index: number }
  | { readonly kind: 'focus-input' }
  | { readonly kind: 'help' }
  | { readonly kind: 'blur' }
  | { readonly kind: 'toggle-sidebar' }
  | { readonly kind: 'toggle-split' };

export interface KeyInfo {
  readonly code: string;
  readonly key: string;
  readonly altKey: boolean;
  readonly ctrlKey: boolean;
  readonly metaKey: boolean;
  readonly inEditable: boolean;
}

/** Rangée du haut du clavier, de gauche à droite : 12 touches physiques. */
export const TOP_ROW_CODES: readonly string[] = [
  'Digit1', 'Digit2', 'Digit3', 'Digit4', 'Digit5', 'Digit6', 'Digit7', 'Digit8', 'Digit9', 'Digit0', 'Minus', 'Equal',
];

/** Libellé affiché pour chaque position (disposition QWERTY ; AZERTY : « ) » au lieu de « - »). */
export const TOP_ROW_LABELS: readonly string[] = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '0', '-', '='];

const NUMPAD = /^Numpad([0-9])$/;

/** Position (0 = première) associée à une touche physique, ou -1. */
export function topRowIndex(code: string): number {
  const numpad = NUMPAD.exec(code)?.[1];
  if (numpad !== undefined) return numpad === '0' ? 9 : Number(numpad) - 1;
  return TOP_ROW_CODES.indexOf(code);
}

/** Libellé de la touche qui ouvre le n-ième module, ou null au-delà de 12. */
export function shortcutLabel(index: number): string | null {
  return TOP_ROW_LABELS[index] ?? null;
}

export function resolveShortcut(k: KeyInfo, toolCount: number): ShortcutAction | null {
  if (k.inEditable) {
    return k.key === 'Escape' ? { kind: 'blur' } : null;
  }
  // Ne jamais détourner les raccourcis du navigateur ou du système.
  if (k.altKey || k.ctrlKey || k.metaKey) return null;

  if (k.key === '?') return { kind: 'help' };
  if (k.key === '/') return { kind: 'focus-input' };
  if (k.key === 'b' || k.key === 'B') return { kind: 'toggle-sidebar' };
  if (k.key === 's' || k.key === 'S') return { kind: 'toggle-split' };

  const index = topRowIndex(k.code);
  if (index >= 0) return index < toolCount ? { kind: 'tool', index } : null;
  return null;
}

export function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  if (target.isContentEditable) return true;
  return target instanceof HTMLInputElement
    || target instanceof HTMLTextAreaElement
    || target instanceof HTMLSelectElement;
}

export interface ShortcutHandlers {
  readonly toolCount: number;
  readonly onTool: (index: number) => void;
  readonly onFocusInput: () => void;
  readonly onHelp: () => void;
  readonly onToggleSidebar: () => void;
  readonly onToggleSplit: () => void;
}

export function installShortcuts(handlers: ShortcutHandlers): () => void {
  const listener = (event: KeyboardEvent): void => {
    if (event.defaultPrevented || event.isComposing) return;
    const action = resolveShortcut(
      {
        code: event.code,
        key: event.key,
        altKey: event.altKey,
        ctrlKey: event.ctrlKey,
        metaKey: event.metaKey,
        inEditable: isEditableTarget(event.target),
      },
      handlers.toolCount,
    );
    if (action === null) return;
    event.preventDefault();
    switch (action.kind) {
      case 'tool':
        handlers.onTool(action.index);
        break;
      case 'focus-input':
        handlers.onFocusInput();
        break;
      case 'help':
        handlers.onHelp();
        break;
      case 'toggle-sidebar':
        handlers.onToggleSidebar();
        break;
      case 'toggle-split':
        handlers.onToggleSplit();
        break;
      case 'blur':
        if (event.target instanceof HTMLElement) event.target.blur();
        break;
    }
  };
  document.addEventListener('keydown', listener);
  return () => document.removeEventListener('keydown', listener);
}
