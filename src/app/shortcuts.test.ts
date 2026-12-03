import { describe, expect, it } from 'vitest';
import { resolveShortcut, type KeyInfo } from './shortcuts';

const key = (over: Partial<KeyInfo>): KeyInfo => ({
  code: '', key: '', altKey: false, ctrlKey: false, metaKey: false, inEditable: false, ...over,
});

describe('raccourcis clavier', () => {
  it('Digit1 ouvre le premier outil (QWERTY)', () => {
    expect(resolveShortcut(key({ code: 'Digit1', key: '1' }), 5)).toEqual({ kind: 'tool', index: 0 });
  });
  it('Digit1 ouvre le premier outil même en AZERTY (key "&")', () => {
    expect(resolveShortcut(key({ code: 'Digit1', key: '&' }), 5)).toEqual({ kind: 'tool', index: 0 });
  });
  it('accepte le pavé numérique', () => {
    expect(resolveShortcut(key({ code: 'Numpad5', key: '5' }), 5)).toEqual({ kind: 'tool', index: 4 });
  });
  it('ignore un chiffre au-delà du nombre d\'outils', () => {
    expect(resolveShortcut(key({ code: 'Digit6', key: '6' }), 5)).toBeNull();
  });
  it.each([{ altKey: true }, { ctrlKey: true }, { metaKey: true }])(
    'ne détourne pas les raccourcis navigateur (%o)',
    (mods) => expect(resolveShortcut(key({ code: 'Digit1', key: '1', ...mods }), 5)).toBeNull(),
  );
  it('n\'intercepte rien pendant la saisie, sauf Échap', () => {
    expect(resolveShortcut(key({ code: 'Digit1', key: '1', inEditable: true }), 5)).toBeNull();
    expect(resolveShortcut(key({ key: '/', inEditable: true }), 5)).toBeNull();
    expect(resolveShortcut(key({ key: 'Escape', inEditable: true }), 5)).toEqual({ kind: 'blur' });
  });
  it('"/" donne le focus au premier champ', () => {
    expect(resolveShortcut(key({ code: 'Period', key: '/' }), 5)).toEqual({ kind: 'focus-input' });
  });
  it('ignore Digit0', () => {
    expect(resolveShortcut(key({ code: 'Digit0', key: '0' }), 5)).toBeNull();
  });
});
