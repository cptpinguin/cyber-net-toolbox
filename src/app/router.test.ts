import { describe, expect, it } from 'vitest';
import { parseRoute, routeHref } from './router';

const KNOWN = ['cidr', 'jwt', 'firewall'] as const;

describe('router', () => {
  it('construit un href canonique', () => {
    expect(routeHref('cidr')).toBe('#/cidr');
  });
  it.each([
    ['#/cidr', 'cidr'],
    ['#/jwt', 'jwt'],
  ])('résout %s', (hash, expected) => {
    expect(parseRoute(hash, KNOWN)).toBe(expected);
  });
  it.each(['', '#', '#/', '#cidr', '#/unknown', '#/cidr/extra', '#/cidr?x=1', '#/CIDR', '#/eyJhbGciOi.payload.sig'])(
    'rejette %s',
    (hash) => expect(parseRoute(hash, KNOWN)).toBeNull(),
  );
});
