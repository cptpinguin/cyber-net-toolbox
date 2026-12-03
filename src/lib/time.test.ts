import { describe, expect, it } from 'vitest';
import { formatAbsolute, formatIsoUtc, formatRelative } from './time';

describe('time', () => {
  const now = 1_800_000_000;
  it.each([
    [now - 3 * 3600, 'il y a 3 heures'],
    [now + 2 * 86_400, 'après-demain'],
    [now + 90, 'dans 1 minute'],
    [now, 'maintenant'],
  ])('relatif %d', (s, expected) => expect(formatRelative(s, now)).toBe(expected));
  it('ISO UTC', () => expect(formatIsoUtc(0)).toBe('1970-01-01T00:00:00.000Z'));
  it('hors plage de Date : null au lieu d\'une exception', () => {
    expect(formatAbsolute(1e17)).toBeNull();
    expect(formatIsoUtc(1e17)).toBeNull();
  });
});
