import { describe, expect, it } from 'vitest';
import { BASICS, START } from './docs';
import { blockSegments, buildDetectors, checkUnit, richSegments, type Segment } from './editorial';
import { GLOSSARY } from './glossary';
import { GUIDES } from './guides';
import { DOCUMENTED_TOOLS, type Block, type Rich } from './model';
import { SCENARIOS } from './scenarios';

const glossaryIds = new Set(GLOSSARY.map((e) => e.id));

function* inlinesOf(blocks: readonly Block[]): Generator<Rich> {
  for (const block of blocks) {
    if (block.kind === 'p') yield block.text;
    else if (block.kind === 'list') yield* block.items;
    else if (block.kind === 'table') yield* block.rows.flat();
    else if (block.kind === 'callout') yield block.text;
  }
}

function allRich(): Rich[] {
  const out: Rich[] = [];
  for (const chapter of [START, ...BASICS, ...GUIDES]) for (const s of chapter.sections) out.push(...inlinesOf(s.blocks));
  for (const s of SCENARIOS) out.push(...inlinesOf(s.context), ...s.steps, ...inlinesOf(s.interpretation), ...s.pitfalls);
  for (const e of GLOSSARY) out.push(e.definition);
  return out;
}

describe('glossaire', () => {
  it('a des identifiants uniques', () => {
    expect(glossaryIds.size).toBe(GLOSSARY.length);
  });

  it('contient les termes exigés par le cahier des charges et les ajouts demandés', () => {
    const required = [
      'ascii', 'base64', 'bit', 'broadcast', 'cidr', 'cli', 'csp', 'pare-feu', 'hash', 'hexadecimal', 'hsts', 'http',
      'ipv4', 'json', 'jwt', 'masque', 'nftables', 'octet', 'payload', 'port', 'protocole', 'rfc-1918', 'sha-256',
      'ssh', 'tcp', 'timestamp', 'udp', 'ufw', 'wildcard', 'xss',
      'acl', 'dom', 'reverse-proxy', 'socket', 'stateless', 'vpn', 'vps',
      'chmod', 'umask', 'suid', 'sgid', 'sticky-bit', 'lvm', 'pv', 'vg', 'lv', 'ext4', 'xfs', 'regex', 'diff',
      'ed25519', 'entropie', 'uuid', 'split-view',
    ];
    expect(required.filter((id) => !glossaryIds.has(id))).toEqual([]);
  });

  it('a des renvois « voir aussi » résolus et sans auto-référence', () => {
    for (const e of GLOSSARY) {
      for (const id of e.seeAlso ?? []) {
        expect(glossaryIds.has(id), `${e.id} -> ${id}`).toBe(true);
        expect(id).not.toBe(e.id);
      }
    }
  });

  it('garde des définitions courtes', () => {
    for (const e of GLOSSARY) {
      const length = e.definition.map((i) => (typeof i === 'string' ? i : 'label' in i ? i.label : Object.values(i)[0] ?? '')).join('').length;
      expect(length, e.id).toBeLessThan(420);
    }
  });
});

describe('contenu', () => {
  it('a des identifiants de section et de scénario uniques', () => {
    const ids = [...[START, ...BASICS, ...GUIDES].flatMap((ch) => ch.sections.map((s) => s.id)), ...SCENARIOS.map((s) => s.id)];
    const chapterIds = [START, ...BASICS, ...GUIDES].map((ch) => ch.id);
    expect(new Set(chapterIds).size).toBe(chapterIds.length);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('ne renvoie que vers des termes existants', () => {
    const missing = allRich().flat().flatMap((i) => (typeof i === 'object' && 'term' in i && !glossaryIds.has(i.term) ? [i.term] : []));
    expect(missing).toEqual([]);
  });

  it('associe un chapitre des fondamentaux à chacun des onze outils documentés', () => {
    expect(BASICS.map((ch) => ch.tool).sort()).toEqual([...DOCUMENTED_TOOLS].sort());
  });

  it('fournit un mode d\'emploi par outil, sur le même plan en six sections', () => {
    expect(GUIDES.map((ch) => ch.tool).sort()).toEqual([...DOCUMENTED_TOOLS].sort());
    for (const guide of GUIDES) expect(guide.sections, guide.id).toHaveLength(6);
  });

  it('propose au moins trois scénarios par outil, trente-six au total', () => {
    for (const tool of DOCUMENTED_TOOLS) expect(SCENARIOS.filter((s) => s.tool === tool).length, tool).toBeGreaterThanOrEqual(3);
    expect(SCENARIOS).toHaveLength(36);
  });

  it('ne contient plus de consigne propre au mobile (application 100 % poste de travail)', () => {
    expect(START.sections.map((s) => s.id)).not.toContain('mobile');
    expect(START.sections.map((s) => s.id)).toContain('espace-de-travail');
  });

  it('structure chaque scénario en contexte, étapes, interprétation et pièges', () => {
    for (const s of SCENARIOS) {
      expect(s.context.length, s.id).toBeGreaterThan(0);
      expect(s.steps.length, s.id).toBeGreaterThan(0);
      expect(s.interpretation.length, s.id).toBeGreaterThan(0);
      expect(s.pitfalls.length, s.id).toBeGreaterThan(0);
    }
  });
});

describe('règle éditoriale : premier terme technique expliqué ou renvoyé au glossaire', () => {
  const detectors = buildDetectors(GLOSSARY);
  const blocks = (list: readonly Block[]): Segment[] => list.flatMap(blockSegments);

  it('détecte un terme non expliqué et accepte une parenthèse ou un renvoi', () => {
    expect(checkUnit('t', [{ text: 'Ouvrez le port.' }], detectors).map((v) => v.term)).toEqual(['port']);
    expect(checkUnit('t', [{ text: 'Ouvrez le port (numéro du service).' }], detectors)).toEqual([]);
    expect(checkUnit('t', [...richSegments([{ term: 'port', label: 'port' }]), { text: ' puis le port 22.' }], detectors)).toEqual([]);
  });

  it('est respectée dans la prise en main, les fondamentaux et les modes d\'emploi', () => {
    const violations = [START, ...BASICS, ...GUIDES].flatMap((ch) => ch.sections.flatMap((s) => checkUnit(`${ch.id}/${s.id}`, blocks(s.blocks), detectors)));
    expect(violations).toEqual([]);
  });

  it('est respectée dans les scénarios', () => {
    const violations = SCENARIOS.flatMap((s) => checkUnit(s.id, [
      ...blocks(s.context),
      ...s.steps.flatMap(richSegments),
      ...blocks(s.interpretation),
      ...s.pitfalls.flatMap(richSegments),
    ], detectors));
    expect(violations).toEqual([]);
  });
});
