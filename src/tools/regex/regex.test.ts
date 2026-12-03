import { describe, expect, it } from 'vitest';
import { LIBRARY, SAMPLES } from './library';
import {
  REDOS_ADJACENT, REDOS_ALTERNATION, REDOS_BACKREF, REDOS_DOTSTAR, REDOS_NESTED, analyzeRedos, compile, grepCommands,
  lineOf, lineStarts, runRegex, segments, toGrep, topValues,
} from './regex';

const re = (pattern: string, flags: ('g' | 'i' | 'm')[] = ['g']): RegExp => {
  const r = compile(pattern, flags);
  if (!r.ok) throw new Error(r.error);
  return r.value;
};

describe('regex : compilation', () => {
  it('refuse un motif vide, invalide ou trop long', () => {
    expect(compile('', ['g']).ok).toBe(false);
    expect(compile('(abc', ['g']).ok).toBe(false);
    expect(compile('a'.repeat(1001), ['g']).ok).toBe(false);
  });
  it('n\'accepte que les drapeaux g, i et m', () => {
    expect(re('a', ['g', 'i', 'm']).flags).toBe('gim');
    expect(re('a', ['i', 'i']).flags).toBe('i');
  });
});

describe('regex : garde-fou anti-ReDoS', () => {
  it.each(['(a+)+', '(\\w+\\s?)*$', '((ab)*)+', '(?:x+y?)+', '(.*a){12}', '(a*)*b'])('bloque les quantificateurs imbriqués : %s', (p) => {
    expect(analyzeRedos(p).blocking).toContain(REDOS_NESTED);
  });
  it.each([
    ['(a|ab)*c', REDOS_ALTERNATION],
    ['\\d+\\d+x', REDOS_ADJACENT],
    ['.*.*=', REDOS_ADJACENT],
    ['a.*b.*c.*d', REDOS_DOTSTAR],
    ['(\\w)\\1', REDOS_BACKREF],
  ])('avertit pour %s', (p, warning) => {
    const report = analyzeRedos(p);
    expect(report.blocking).toEqual([]);
    expect(report.warnings).toContain(warning);
  });
  it.each([
    '\\d+\\.\\d+', '[a+]+', '\\(a+\\)+', '(?:\\d{1,3}\\.){3}\\d{1,3}', 'a+b+c+', '^\\S+ \\S+$', '(abc)+',
  ])('ne signale rien pour le motif sûr %s', (p) => {
    expect(analyzeRedos(p)).toEqual({ blocking: [], warnings: [] });
  });
  it('n\'exécute aucun motif de la bibliothèque avec un blocage', () => {
    for (const lib of LIBRARY) expect(analyzeRedos(lib.pattern).blocking, lib.id).toEqual([]);
  });
});

describe('regex : exécution bornée', () => {
  const text = 'ligne un 10\nligne deux 20\n\nligne quatre 40';

  it('numérote les lignes', () => {
    const starts = lineStarts(text);
    expect(starts).toEqual([0, 12, 26, 27]);
    expect(lineOf(starts, 0)).toBe(1);
    expect(lineOf(starts, 13)).toBe(2);
    expect(lineOf(starts, 30)).toBe(4);
  });
  it('liste toutes les correspondances avec g, une seule sans', () => {
    const all = runRegex(re('(\\d)(\\d)'), text);
    expect(all.matches.map((m) => [m.text, m.line, m.groups])).toEqual([
      ['10', 1, ['1', '0']], ['20', 2, ['2', '0']], ['40', 4, ['4', '0']],
    ]);
    expect(all.matchedLines).toBe(3);
    expect(all.totalLines).toBe(4);
    expect(runRegex(re('\\d+', []), text).matches).toHaveLength(1);
  });
  it('expose les groupes nommés', () => {
    expect(runRegex(re('(?<mot>deux)'), text).matches[0]?.named).toEqual({ mot: 'deux' });
  });
  it('ne boucle pas sur une correspondance vide', () => {
    expect(runRegex(re('^', ['g', 'm']), text).matches).toHaveLength(4);
    expect(runRegex(re('x*'), 'abc').matches).toHaveLength(4);
  });
  it('s\'arrête au nombre maximal de correspondances', () => {
    const r = runRegex(re('a'), 'a'.repeat(50), { maxMatches: 10 });
    expect(r.matches).toHaveLength(10);
    expect(r.truncated).toBe(true);
  });
  it('s\'arrête quand le budget de temps est dépassé', () => {
    let clock = 0;
    const r = runRegex(re('a'), 'aaaa', { budgetMs: 5, now: () => (clock += 3) });
    expect(r.timedOut).toBe(true);
    expect(r.matches.length).toBeLessThan(4);
  });
  it('découpe le texte pour le surlignage, sans recouvrement', () => {
    const r = runRegex(re('\\d+'), 'a12b3');
    expect(segments('a12b3', r.matches)).toEqual([
      { text: 'a', match: false }, { text: '12', match: true }, { text: 'b', match: false }, { text: '3', match: true },
    ]);
  });
  it('agrège les valeurs d\'un groupe', () => {
    const auth = SAMPLES.find((s) => s.id === 'auth')!.text;
    const r = runRegex(re(LIBRARY.find((l) => l.id === 'ssh-failed')!.pattern), auth);
    expect(topValues(r.matches, 2)[0]).toEqual({ value: '203.0.113.45', count: 3 });
  });
});

describe('regex : bibliothèque et exemples', () => {
  it('utilise uniquement des adresses de documentation', () => {
    const ips = SAMPLES.flatMap((s) => s.text.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) ?? []);
    for (const ip of ips) expect(ip, ip).toMatch(/^(192\.0\.2|198\.51\.100|203\.0\.113)\./);
  });
  it.each(LIBRARY.map((l) => [l.id, l] as const))('%s compile et trouve au moins une correspondance', (_id, lib) => {
    const sample = SAMPLES.find((s) => s.id === lib.sample)!;
    expect(runRegex(re(lib.pattern, [...lib.flags]), sample.text).matches.length).toBeGreaterThan(0);
  });
  it.each(LIBRARY.map((l) => [l.id, l] as const))('%s : l\'équivalent grep -E est du POSIX et sélectionne les mêmes lignes', (_id, lib) => {
    expect(lib.ere).not.toMatch(/\\[dDsSwW]|\(\?|'/);
    // Émulation JavaScript des classes POSIX, pour comparer ligne par ligne.
    const emulated = new RegExp(lib.ere
      .replaceAll('[[:space:]]', '\\s').replaceAll('[^[:space:]]', '\\S'));
    const native = new RegExp(lib.pattern, lib.flags.filter((f) => f !== 'g' && f !== 'm').join(''));
    for (const sample of SAMPLES) {
      for (const line of sample.text.split('\n')) {
        expect(emulated.test(line), `${lib.id} : ${line}`).toBe(native.test(line));
      }
    }
  });
});

describe('regex : traduction pour grep', () => {
  it.each([
    ['\\d+\\.\\d+', '[0-9]+\\.[0-9]+'],
    ['(?:ab)+\\s\\S', '(ab)+[[:space:]][^[:space:]]'],
    ['[\\d\\s.-]+', '[0-9[:space:].-]+'],
    ['(?<ip>\\S+) a.*?b', '([^[:space:]]+) a.*b'],
    ['\\bport\\b \\w+', '\\bport\\b [[:alnum:]_]+'],
    ['a\\/b', 'a/b'],
  ])('%s devient %s', (input, expected) => {
    const r = toGrep(input);
    expect(r.ok && r.value).toMatchObject({ mode: 'E', pattern: expected });
  });
  it.each(['a(?=b)', '(?<!x)y', '\\x41', 'a\\tb', '\\p{L}', '[\\D]'])('bascule en grep -P pour %s', (input) => {
    const r = toGrep(input);
    expect(r.ok && r.value.mode).toBe('P');
  });
  it('refuse une apostrophe ou un caractère de contrôle au lieu de les échapper', () => {
    expect(toGrep('it\'s').ok).toBe(false);
    expect(toGrep('a\u0007b').ok).toBe(false);
  });
  it('produit une commande protégée par -e et des apostrophes', () => {
    const r = grepCommands('-v\\d', ['i'], '/var/log/auth.log');
    expect(r.ok && r.value.filter).toBe('grep -Ei -e \'-v[0-9]\' /var/log/auth.log');
    expect(r.ok && r.value.count).toContain('| sort | uniq -c | sort -rn');
  });
  it('refuse un chemin de journal hors liste', () => {
    expect(grepCommands('a', [], '/var/log/x; rm -rf /').ok).toBe(false);
  });
});
