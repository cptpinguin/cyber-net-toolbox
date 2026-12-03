import { describe, expect, it } from 'vitest';
import css from '../styles/base.css?raw';
import {
  RATIO_DEFAULT, RATIO_MAX, RATIO_MIN, RATIO_VALUES, clampRatio, closePane, defaultCompanion, openIn, openLeft, openRight,
  parseSidebar, parseSplit, placeDocs, placeHelp, planPanes, ratioFromKey, ratioFromPointer, safeRead, safeWrite,
  serializeSplit, setRatio, swapPanes, toggleSplit, type KeyValueStore, type Workspace,
} from './layout';

type Id = 'cidr' | 'jwt' | 'regex' | 'docs';
const KNOWN: readonly Id[] = ['cidr', 'jwt', 'regex', 'docs'];
const WS: Workspace<Id> = { split: true, left: 'cidr', right: 'docs', ratio: 50 };
const distinct = (ws: Workspace<Id>): boolean => ws.left !== ws.right;

describe('espace de travail : ratio du séparateur', () => {
  it('borne le ratio entre 25 et 75 %, en entier', () => {
    expect(clampRatio(10)).toBe(RATIO_MIN);
    expect(clampRatio(90)).toBe(RATIO_MAX);
    expect(clampRatio(41.6)).toBe(42);
    expect(clampRatio(Number.NaN)).toBe(RATIO_DEFAULT);
  });
  it('convertit la position du pointeur en pourcentage de la zone', () => {
    expect(ratioFromPointer(600, 200, 800)).toBe(50);
    expect(ratioFromPointer(250, 200, 800)).toBe(RATIO_MIN);
    expect(ratioFromPointer(100, 0, 0)).toBe(RATIO_DEFAULT);
  });
  it('suit le motif clavier WAI-ARIA du séparateur', () => {
    expect(ratioFromKey(50, 'ArrowLeft')).toBe(45);
    expect(ratioFromKey(73, 'ArrowRight')).toBe(RATIO_MAX);
    expect(ratioFromKey(40, 'Home')).toBe(RATIO_MIN);
    expect(ratioFromKey(40, 'End')).toBe(RATIO_MAX);
    expect(ratioFromKey(40, 'Enter')).toBe(RATIO_DEFAULT);
    expect(ratioFromKey(40, 'a')).toBeNull();
  });
  it('réutilise l\'état inchangé (pas de rendu inutile)', () => {
    expect(setRatio(WS, 50)).toBe(WS);
    expect(setRatio(WS, 80).ratio).toBe(RATIO_MAX);
  });
  it('a une règle CSS pour chaque valeur de ratio (pas d\'attribut style)', () => {
    expect(RATIO_VALUES).toHaveLength(51);
    for (const r of RATIO_VALUES) expect(css, `ratio ${r}`).toContain(`[data-ratio="${r}"]`);
  });
});

describe('espace de travail : transitions', () => {
  it('ouvre un outil à gauche, ou échange s\'il est déjà à droite', () => {
    expect(openLeft(WS, 'jwt')).toEqual({ ...WS, left: 'jwt' });
    expect(openLeft(WS, 'docs')).toEqual({ ...WS, left: 'docs', right: 'cidr' });
    expect(openLeft(WS, 'cidr')).toBe(WS);
  });
  it('ouvre un outil à droite, ou échange s\'il est déjà à gauche', () => {
    expect(openRight(WS, 'regex')).toEqual({ ...WS, right: 'regex' });
    expect(openRight(WS, 'cidr')).toEqual(swapPanes(WS));
  });
  it('ne monte jamais deux fois le même outil, quelle que soit la suite d\'actions', () => {
    let ws: Workspace<Id> = WS;
    const actions: ((w: Workspace<Id>) => Workspace<Id>)[] = [
      (w) => openIn(w, 'right', 'cidr'), (w) => openIn(w, 'left', 'docs'), (w) => openIn(w, 'right', 'jwt'),
      (w) => placeHelp(w, 'left', 'docs'), (w) => placeHelp(w, 'right', 'docs'), (w) => placeDocs(w, 'left', 'docs'),
      swapPanes, toggleSplit, (w) => closePane(w, 'left'), (w) => openLeft(w, w.right),
    ];
    for (let round = 0; round < 50; round += 1) {
      ws = actions[(round * 7) % actions.length]!(ws);
      expect(distinct(ws), JSON.stringify(ws)).toBe(true);
    }
  });
  it('ferme un panneau en gardant l\'autre à gauche', () => {
    expect(closePane(WS, 'right')).toEqual({ ...WS, split: false });
    expect(closePane(WS, 'left')).toEqual({ ...WS, split: false, left: 'docs', right: 'cidr' });
    const single = { ...WS, split: false };
    expect(closePane(single, 'left')).toBe(single);
  });
});

describe('espace de travail : aide synchronisée', () => {
  it('ouvre l\'aide dans le panneau opposé sans remplacer l\'outil courant', () => {
    const ws: Workspace<Id> = { ...WS, right: 'jwt' };
    expect(placeHelp(ws, 'left', 'docs')).toEqual({ ...ws, right: 'docs' });
    expect(placeHelp(ws, 'right', 'docs')).toEqual({ ...ws, left: 'docs' });
  });
  it('remplace l\'outil hors mode scindé (comportement historique)', () => {
    expect(placeHelp({ ...WS, split: false, right: 'jwt' }, 'left', 'docs').left).toBe('docs');
  });
  it('ne fait rien depuis un panneau qui affiche déjà la documentation', () => {
    expect(placeHelp(WS, 'right', 'docs')).toBe(WS);
  });
  it('« ? » ouvre la documentation à l\'opposé du panneau actif, sauf si elle est affichée', () => {
    const ws: Workspace<Id> = { ...WS, right: 'jwt' };
    expect(placeDocs(ws, 'left', 'docs').right).toBe('docs');
    expect(placeDocs(ws, 'right', 'docs').left).toBe('docs');
    expect(placeDocs(WS, 'left', 'docs')).toBe(WS);
  });
  it('choisit la documentation comme compagnon par défaut', () => {
    expect(defaultCompanion<Id>('cidr', 'docs', KNOWN)).toBe('docs');
    expect(defaultCompanion<Id>('docs', 'docs', KNOWN)).toBe('cidr');
  });
});

describe('espace de travail : réconciliation des panneaux', () => {
  it('monte le panneau droit à l\'ouverture du mode scindé', () => {
    expect(planPanes<Id>(['cidr', null], ['cidr', 'docs'])).toEqual({ swap: false, mountLeft: false, mountRight: true, unmountRight: false });
  });
  it('déplace les panneaux lors d\'un échange, sans remontage', () => {
    expect(planPanes<Id>(['cidr', 'docs'], ['docs', 'cidr'])).toEqual({ swap: true, mountLeft: false, mountRight: false, unmountRight: false });
  });
  it('déplace puis complète quand un seul outil change de côté', () => {
    expect(planPanes<Id>(['cidr', 'docs'], ['docs', 'jwt'])).toEqual({ swap: true, mountLeft: false, mountRight: true, unmountRight: false });
    expect(planPanes<Id>(['cidr', 'docs'], ['jwt', 'cidr'])).toEqual({ swap: true, mountLeft: true, mountRight: false, unmountRight: false });
  });
  it('démonte le panneau droit à la fermeture du mode scindé', () => {
    expect(planPanes<Id>(['cidr', 'docs'], ['cidr', null])).toEqual({ swap: false, mountLeft: false, mountRight: false, unmountRight: true });
    expect(planPanes<Id>(['cidr', 'docs'], ['docs', null])).toEqual({ swap: true, mountLeft: false, mountRight: false, unmountRight: true });
  });
  it('ne fait rien quand rien ne change', () => {
    expect(planPanes<Id>(['cidr', 'docs'], ['cidr', 'docs'])).toEqual({ swap: false, mountLeft: false, mountRight: false, unmountRight: false });
  });
});

describe('espace de travail : persistance de session', () => {
  it('relit l\'état de la barre latérale, développée par défaut', () => {
    expect(parseSidebar('collapsed')).toBe('collapsed');
    expect(parseSidebar('expanded')).toBe('expanded');
    expect(parseSidebar(null)).toBe('expanded');
    expect(parseSidebar('<script>')).toBe('expanded');
  });
  it('sérialise et relit le mode scindé à l\'identique', () => {
    const ws: Workspace<Id> = { split: true, left: 'cidr', right: 'regex', ratio: 63 };
    expect(serializeSplit(ws)).toBe('1|regex|63');
    expect(parseSplit<Id>(serializeSplit(ws), KNOWN, 'cidr', 'docs')).toEqual(ws);
  });
  it.each([
    null, '', '1|docs', '2|docs|50', '1|inconnu|50', '1|docs|90', '1|docs|10', '1|docs|5', '1|DOCS|50', '1|docs|50|x', '1|cidr|50',
  ])('revient à l\'état par défaut pour une valeur invalide : %j', (raw) => {
    expect(parseSplit<Id>(raw, KNOWN, 'cidr', 'docs')).toEqual({ split: false, left: 'cidr', right: 'docs', ratio: RATIO_DEFAULT });
  });
  it('tolère un stockage indisponible ou qui lève une exception', () => {
    const broken: KeyValueStore = {
      getItem: () => { throw new Error('SecurityError'); },
      setItem: () => { throw new Error('QuotaExceededError'); },
    };
    expect(safeRead(broken, 'k')).toBeNull();
    expect(() => safeWrite(broken, 'k', 'v')).not.toThrow();
    expect(safeRead(null, 'k')).toBeNull();
    const map = new Map<string, string>();
    const store: KeyValueStore = { getItem: (k) => map.get(k) ?? null, setItem: (k, v) => void map.set(k, v) };
    safeWrite(store, 'k', 'v');
    expect(safeRead(store, 'k')).toBe('v');
  });
});
