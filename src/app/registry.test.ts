import { describe, expect, it } from 'vitest';
import { TOOLS } from './registry';

describe('registre des outils', () => {
  it('déclare exactement les 6 modules prévus, dans l\'ordre', () => {
    expect(TOOLS.map((t) => t.id)).toEqual(['cidr', 'jwt', 'firewall', 'encoding', 'headers', 'docs']);
  });
  it('utilise des identifiants uniques et compatibles avec isSafeHref', () => {
    const ids = TOOLS.map((t) => t.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of ids) expect(id).toMatch(/^[a-z]+$/);
  });
  it('reste adressable par les touches 1 à 9', () => {
    expect(TOOLS.length).toBeLessThanOrEqual(9);
  });
});

describe('registre et documentation', () => {
  it('place la documentation en dernier (touche 6, après les outils)', () => {
    expect(TOOLS[TOOLS.length - 1]?.id).toBe('docs');
  });
  it('utilise les mêmes libellés courts que la documentation', async () => {
    const { TOOL_NAMES } = await import('../tools/docs/catalog');
    for (const [id, label] of Object.entries(TOOL_NAMES)) {
      expect(TOOLS.find((t) => t.id === id)?.navLabel).toBe(label);
    }
  });
});
