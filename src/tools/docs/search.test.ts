import { describe, expect, it } from 'vitest';
import { buildCatalog, indexLetter, searchCatalog, SORTED_GLOSSARY } from './catalog';
import { highlightRanges, normalize, prepare, score, tokenize } from './search';

describe('normalize / tokenize', () => {
  it('ignore la casse et les accents', () => {
    expect(normalize('Réseau ÉTENDU')).toBe('reseau etendu');
  });

  it('découpe sur les espaces et dédoublonne', () => {
    expect(tokenize('  Port  port\tTCP ')).toEqual(['port', 'tcp']);
    expect(tokenize('   ')).toEqual([]);
  });
});

describe('score', () => {
  const doc = prepare({ title: 'Les ports réseau', keys: ['iana', 'bien connus'], body: 'Le port désigne le service.' });

  it('exige tous les mots (ET logique)', () => {
    expect(score(doc, tokenize('port iana'))).toBeGreaterThan(0);
    expect(score(doc, tokenize('port inexistant'))).toBe(0);
    expect(score(doc, [])).toBe(0);
  });

  it('privilégie le titre, puis les mots-clés, puis le corps', () => {
    expect(score(doc, ['reseau'])).toBe(3);
    expect(score(doc, ['iana'])).toBe(2);
    expect(score(doc, ['service'])).toBe(1);
    expect(score(prepare({ title: 'Port', keys: [], body: '' }), ['port'])).toBeGreaterThan(score(prepare({ title: 'Transport', keys: [], body: '' }), ['port']));
  });
});

describe('highlightRanges', () => {
  it('surligne dans le texte d\'origine, accents compris', () => {
    const text = 'Le réseau privé';
    const ranges = highlightRanges(text, ['reseau']);
    expect(ranges.map(([s, e]) => text.slice(s, e))).toEqual(['réseau']);
  });

  it('fusionne les plages qui se chevauchent', () => {
    expect(highlightRanges('abcdef', ['abc', 'cde'])).toEqual([[0, 5]]);
  });

  it('ne renvoie rien sans mot ou sans texte', () => {
    expect(highlightRanges('texte', [])).toEqual([]);
    expect(highlightRanges('', ['a'])).toEqual([]);
  });
});

describe('catalogue réel', () => {
  const catalog = buildCatalog();

  it('trouve « reseau » sans accent', () => {
    expect(searchCatalog(catalog, 'reseau').length).toBeGreaterThan(5);
  });

  it('remonte l\'entrée de glossaire Pare-feu en premier pour « firewall »', () => {
    const [first] = searchCatalog(catalog, 'firewall');
    expect(first?.item.kind === 'glossary' && first.item.entry.id).toBe('pare-feu');
  });

  it('ne trouve rien pour une requête absurde', () => {
    expect(searchCatalog(catalog, 'zzqxw')).toEqual([]);
  });

  it('trie le glossaire à la française et calcule les lettres d\'index', () => {
    const terms = SORTED_GLOSSARY.map((e) => e.term);
    expect(terms.indexOf('Encodage URL (percent-encoding)')).toBeLessThan(terms.indexOf('Hash (empreinte, hachage)'));
    expect(indexLetter('Échap')).toBe('E');
    expect(indexLetter('127.0.0.1')).toBe('#');
  });
});
