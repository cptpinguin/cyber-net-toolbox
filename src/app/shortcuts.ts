/**
 * Raccourcis clavier globaux.
 *
 * Choix de conception :
 *  - touches 1..9 SANS modificateur, hors champ de saisie : Alt+1..9 est
 *    réservé au changement d'onglet par Firefox et Chromium sous Linux ;
 *  - détection par `event.code` (touche physique) et non `event.key` : sur
 *    un clavier AZERTY, la touche "1" produit "&" sans Maj ;
 *  - "/" (via `event.key`, quelle que soit la disposition) place le focus
 *    sur le premier champ de l'outil ; Échap quitte le champ ;
 *  - "?" (via `event.key` : Maj+, en AZERTY, Maj+/ en QWERTY) ouvre la
 *    documentation. Maj n'est donc pas un modificateur bloquant.
 */
export type ShortcutAction =
  | { readonly kind: 'tool'; readonly index: number }
  | { readonly kind: 'focus-input' }
  | { readonly kind: 'help' }
  | { readonly kind: 'blur' };

export interface KeyInfo {
  readonly code: string;
  readonly key: string;
  readonly altKey: boolean;
  readonly ctrlKey: boolean;
  readonly metaKey: boolean;
  readonly inEditable: boolean;
}

const DIGIT_CODE = /^(?:Digit|Numpad)([1-9])$/;

export function resolveShortcut(k: KeyInfo, toolCount: number): ShortcutAction | null {
  if (k.inEditable) {
    return k.key === 'Escape' ? { kind: 'blur' } : null;
  }
  // Ne jamais détourner les raccourcis du navigateur ou du système.
  if (k.altKey || k.ctrlKey || k.metaKey) return null;

  const digit = DIGIT_CODE.exec(k.code)?.[1];
  if (digit !== undefined) {
    const index = Number(digit) - 1;
    return index < toolCount ? { kind: 'tool', index } : null;
  }
  if (k.key === '?') return { kind: 'help' };
  if (k.key === '/') return { kind: 'focus-input' };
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
      case 'blur':
        if (event.target instanceof HTMLElement) event.target.blur();
        break;
    }
  };
  document.addEventListener('keydown', listener);
  return () => document.removeEventListener('keydown', listener);
}
