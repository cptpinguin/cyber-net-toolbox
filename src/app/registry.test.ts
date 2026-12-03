import { describe, expect, it } from 'vitest';
import { CATEGORIES, TOOLS } from './registry';
import { TOP_ROW_CODES } from './shortcuts';

describe('registre des outils', () => {
  it('déclare exactement les 12 modules prévus, dans l\'ordre', () => {
    expect(TOOLS.map((t) => t.id)).toEqual([
      'cidr', 'firewall', 'headers', 'chmod', 'lvm', 'regex', 'diff', 'jwt', 'encoding', 'ssh', 'secrets', 'docs',
    ]);
  });
  it('utilise des identifiants uniques et compatibles avec isSafeHref', () => {
    const ids = TOOLS.map((t) => t.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of ids) expect(id).toMatch(/^[a-z]+$/);
  });
  it('reste adressable par les 12 touches de la rangée du haut', () => {
    expect(TOOLS.length).toBeLessThanOrEqual(TOP_ROW_CODES.length);
  });
  it('regroupe les modules par catégorie, sans catégorie éclatée', () => {
    const order = TOOLS.map((t) => t.category).filter((c, i, all) => i === 0 || all[i - 1] !== c);
    expect(order).toEqual(CATEGORIES.map((c) => c.id));
    expect(new Set(order).size).toBe(order.length);
  });
  it('fournit une abréviation de deux caractères unique pour la barre repliée', () => {
    const abbrs = TOOLS.map((t) => t.abbr);
    for (const a of abbrs) expect(a).toMatch(/^[A-Z]{2}$/);
    expect(new Set(abbrs).size).toBe(abbrs.length);
  });
});

describe('registre et documentation', () => {
  it('place la documentation en dernier (touche « = », après les outils)', () => {
    expect(TOOLS[TOOLS.length - 1]?.id).toBe('docs');
    expect(TOOLS[TOOLS.length - 1]?.category).toBe('docs');
  });
  it('utilise les mêmes libellés courts que la documentation', async () => {
    const { TOOL_NAMES } = await import('../tools/docs/catalog');
    expect(Object.keys(TOOL_NAMES).sort()).toEqual(TOOLS.filter((t) => t.id !== 'docs').map((t) => t.id).sort());
    for (const [id, label] of Object.entries(TOOL_NAMES)) {
      expect(TOOLS.find((t) => t.id === id)?.navLabel).toBe(label);
    }
  });
});
