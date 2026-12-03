import { describe, expect, it } from 'vitest';
import { TOOLS } from './registry';

describe('registre des outils', () => {
  it('déclare exactement les 5 modules prévus, dans l\'ordre', () => {
    expect(TOOLS.map((t) => t.id)).toEqual(['cidr', 'jwt', 'firewall', 'encoding', 'headers']);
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
