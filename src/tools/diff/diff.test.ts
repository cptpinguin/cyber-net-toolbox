import { describe, expect, it } from 'vitest';
import { MAX_LINES, diffLines, splitLines, unifiedDiff, type DiffResult } from './diff';

const run = (a: string, b: string, ignoreTrailingWhitespace = false): DiffResult => {
  const r = diffLines(a, b, { ignoreTrailingWhitespace });
  if (!r.ok) throw new Error(r.error);
  return r.value;
};
const signs = (r: DiffResult) => r.lines.map((l) => `${l.kind === 'add' ? '+' : l.kind === 'del' ? '-' : ' '}${l.text}`);

describe('diff : découpage', () => {
  it('ignore le saut de ligne final et normalise CRLF', () => {
    expect(splitLines('')).toEqual([]);
    expect(splitLines('a\nb\n')).toEqual(['a', 'b']);
    expect(splitLines('a\r\nb')).toEqual(['a', 'b']);
    expect(splitLines('a\n\n')).toEqual(['a', '']);
  });
});

describe('diff : LCS ligne par ligne', () => {
  it('reconnaît deux textes identiques', () => {
    const r = run('a\nb\nc', 'a\nb\nc\n');
    expect(r.identical).toBe(true);
    expect(r.stats).toEqual({ added: 0, removed: 0, unchanged: 3 });
  });
  it('détecte une modification au milieu (suppression avant ajout)', () => {
    const r = run('Port 22\nPermitRootLogin yes\nUsePAM yes', 'Port 22\nPermitRootLogin no\nUsePAM yes');
    expect(signs(r)).toEqual([' Port 22', '-PermitRootLogin yes', '+PermitRootLogin no', ' UsePAM yes']);
    expect(r.stats).toEqual({ added: 1, removed: 1, unchanged: 2 });
  });
  it('numérote chaque côté indépendamment', () => {
    const r = run('a\nb\nc', 'x\na\nc\nd');
    expect(r.lines.map((l) => [l.kind, l.oldNo, l.newNo])).toEqual([
      ['add', null, 1], ['equal', 1, 2], ['del', 2, null], ['equal', 3, 3], ['add', null, 4],
    ]);
  });
  it('trouve une sous-séquence commune de longueur maximale', () => {
    // LCS de ABCBDAB et BDCABA : longueur 4 (exemple classique de Cormen et al.).
    const r = run([...'ABCBDAB'].join('\n'), [...'BDCABA'].join('\n'));
    expect(r.stats.unchanged).toBe(4);
    expect(r.stats.removed).toBe(3);
    expect(r.stats.added).toBe(2);
  });
  it('gère les textes vides', () => {
    expect(run('', 'a\nb').stats).toEqual({ added: 2, removed: 0, unchanged: 0 });
    expect(run('a', '').stats).toEqual({ added: 0, removed: 1, unchanged: 0 });
  });
  it('ignore sur demande les espaces de fin de ligne, en affichant le texte « après »', () => {
    expect(run('a  \nb\t', 'a\nb').identical).toBe(false);
    const r = run('a  \nb\t', 'a\nb', true);
    expect(r.identical).toBe(true);
    expect(r.lines.map((l) => l.text)).toEqual(['a', 'b']);
  });
  it('signale les fins de ligne Windows', () => {
    expect(run('a\r\nb', 'a\nb').crlf).toBe(true);
    expect(run('a\r\nb', 'a\nb').identical).toBe(true);
  });
  it('refuse un texte trop long au lieu de geler l\'onglet', () => {
    expect(diffLines('x\n'.repeat(MAX_LINES + 1), 'y', { ignoreTrailingWhitespace: false }).ok).toBe(false);
    const a = Array.from({ length: 3000 }, (_, i) => `a${i}`).join('\n');
    const b = Array.from({ length: 3000 }, (_, i) => `b${i}`).join('\n');
    expect(diffLines(a, b, { ignoreTrailingWhitespace: false }).ok).toBe(false);
  });
  it('reste rapide quand seul un détail change dans un long fichier (élagage)', () => {
    const lines = Array.from({ length: 15_000 }, (_, i) => `option_${i} = ${i}`);
    const changed = [...lines];
    changed[7000] = 'option_7000 = modifiée';
    const r = run(lines.join('\n'), changed.join('\n'));
    expect(r.stats).toEqual({ added: 1, removed: 1, unchanged: 14_999 });
  });
});

describe('diff : format unifié', () => {
  it('produit des blocs @@ conformes à diff -u', () => {
    const before = Array.from({ length: 10 }, (_, i) => `l${i + 1}`).join('\n');
    const after = before.replace('l5', 'L5').replace('l10', 'l10\nl11');
    expect(unifiedDiff(run(before, after), { before: 'avant', after: 'après' })).toBe([
      '--- avant', '+++ après',
      '@@ -2,9 +2,10 @@',
      ' l2', ' l3', ' l4', '-l5', '+L5', ' l6', ' l7', ' l8', ' l9', ' l10', '+l11',
    ].join('\n'));
  });
  it('sépare deux changements éloignés en deux blocs', () => {
    const before = Array.from({ length: 20 }, (_, i) => `l${i + 1}`).join('\n');
    const after = before.replace('l2\n', 'X\n').replace('l19', 'Y');
    const out = unifiedDiff(run(before, after), { before: 'a', after: 'b' });
    expect(out.match(/^@@/gm)).toHaveLength(2);
    expect(out).toContain('@@ -1,5 +1,5 @@');
    expect(out).toContain('@@ -16,5 +16,5 @@');
  });
  it('écrit -0,0 pour une création de fichier', () => {
    expect(unifiedDiff(run('', 'a\nb'), { before: 'a', after: 'b' })).toContain('@@ -0,0 +1,2 @@');
  });
  it('ne produit rien pour des textes identiques', () => {
    expect(unifiedDiff(run('a', 'a'), { before: 'a', after: 'b' })).toBe('');
  });
});
