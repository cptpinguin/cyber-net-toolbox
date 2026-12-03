import { describe, expect, it } from 'vitest';
import { resolveShortcut, shortcutLabel, topRowIndex, type KeyInfo } from './shortcuts';

const key = (over: Partial<KeyInfo>): KeyInfo => ({
  code: '', key: '', altKey: false, ctrlKey: false, metaKey: false, inEditable: false, ...over,
});

describe('raccourcis clavier : modules', () => {
  it('Digit1 ouvre le premier module (QWERTY)', () => {
    expect(resolveShortcut(key({ code: 'Digit1', key: '1' }), 12)).toEqual({ kind: 'tool', index: 0 });
  });
  it('Digit1 ouvre le premier module même en AZERTY (key "&")', () => {
    expect(resolveShortcut(key({ code: 'Digit1', key: '&' }), 12)).toEqual({ kind: 'tool', index: 0 });
  });
  it('adresse 12 modules avec la rangée du haut : 1…9, 0, puis - et =', () => {
    expect(resolveShortcut(key({ code: 'Digit9', key: '9' }), 12)).toEqual({ kind: 'tool', index: 8 });
    expect(resolveShortcut(key({ code: 'Digit0', key: 'à' }), 12)).toEqual({ kind: 'tool', index: 9 });
    expect(resolveShortcut(key({ code: 'Minus', key: ')' }), 12)).toEqual({ kind: 'tool', index: 10 });
    expect(resolveShortcut(key({ code: 'Equal', key: '=' }), 12)).toEqual({ kind: 'tool', index: 11 });
  });
  it('accepte le pavé numérique (Numpad0 = dixième module)', () => {
    expect(resolveShortcut(key({ code: 'Numpad5', key: '5' }), 12)).toEqual({ kind: 'tool', index: 4 });
    expect(resolveShortcut(key({ code: 'Numpad0', key: '0' }), 12)).toEqual({ kind: 'tool', index: 9 });
  });
  it('ignore une touche au-delà du nombre de modules', () => {
    expect(resolveShortcut(key({ code: 'Digit6', key: '6' }), 5)).toBeNull();
    expect(resolveShortcut(key({ code: 'Equal', key: '=' }), 11)).toBeNull();
  });
  it('associe un libellé à chaque position', () => {
    expect([0, 9, 10, 11].map(shortcutLabel)).toEqual(['1', '0', '-', '=']);
    expect(shortcutLabel(12)).toBeNull();
    expect(topRowIndex('KeyA')).toBe(-1);
  });
  it.each([{ altKey: true }, { ctrlKey: true }, { metaKey: true }])(
    'ne détourne pas les raccourcis navigateur (%o)',
    (mods) => expect(resolveShortcut(key({ code: 'Digit1', key: '1', ...mods }), 12)).toBeNull(),
  );
});

describe('raccourcis clavier : actions', () => {
  it('n\'intercepte rien pendant la saisie, sauf Échap', () => {
    for (const k of [key({ code: 'Digit1', key: '1' }), key({ key: '/' }), key({ key: 'b' }), key({ key: 's' }), key({ key: '?' })]) {
      expect(resolveShortcut({ ...k, inEditable: true }, 12)).toBeNull();
    }
    expect(resolveShortcut(key({ key: 'Escape', inEditable: true }), 12)).toEqual({ kind: 'blur' });
  });
  it('"/" donne le focus au premier champ', () => {
    expect(resolveShortcut(key({ code: 'Period', key: '/' }), 12)).toEqual({ kind: 'focus-input' });
  });
  it('"?" ouvre la documentation, quelle que soit la disposition', () => {
    expect(resolveShortcut(key({ code: 'Comma', key: '?' }), 12)).toEqual({ kind: 'help' });
    expect(resolveShortcut(key({ code: 'Slash', key: '?' }), 12)).toEqual({ kind: 'help' });
  });
  it('"?" l\'emporte sur la touche physique Minus (QWERTZ)', () => {
    expect(resolveShortcut(key({ code: 'Minus', key: '?' }), 12)).toEqual({ kind: 'help' });
  });
  it('"b" plie ou déplie la barre latérale, "s" active l\'écran scindé', () => {
    expect(resolveShortcut(key({ code: 'KeyB', key: 'b' }), 12)).toEqual({ kind: 'toggle-sidebar' });
    expect(resolveShortcut(key({ code: 'KeyB', key: 'B' }), 12)).toEqual({ kind: 'toggle-sidebar' });
    expect(resolveShortcut(key({ code: 'KeyS', key: 's' }), 12)).toEqual({ kind: 'toggle-split' });
  });
  it('"b" et "s" sont ignorés avec Ctrl (Ctrl+S, Ctrl+B restent au navigateur)', () => {
    expect(resolveShortcut(key({ code: 'KeyS', key: 's', ctrlKey: true }), 12)).toBeNull();
    expect(resolveShortcut(key({ code: 'KeyB', key: 'b', ctrlKey: true }), 12)).toBeNull();
  });
});
