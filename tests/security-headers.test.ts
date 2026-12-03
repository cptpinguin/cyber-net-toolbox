/**
 * Garde-fou de non-régression : la politique de sécurité de vercel.json est
 * une exigence produit. Toute modification affaiblissant la CSP fait échouer
 * le build (build:ci) et donc le déploiement Vercel.
 */
import { describe, expect, it } from 'vitest';
import vercelConfig from '../vercel.json' with { type: 'json' };

const globalRule = vercelConfig.headers.find((rule) => rule.source === '/(.*)');
const headers = new Map((globalRule?.headers ?? []).map(({ key, value }) => [key.toLowerCase(), value]));

function parseCsp(value: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const part of value.split(';')) {
    const [name, ...sources] = part.trim().split(/\s+/);
    if (name) directives.set(name.toLowerCase(), sources);
  }
  return directives;
}

const csp = parseCsp(headers.get('content-security-policy') ?? '');

describe('vercel.json : configuration de build', () => {
  it('utilise le preset Vite, npm ci et le build vérifié', () => {
    expect(vercelConfig.framework).toBe('vite');
    expect(vercelConfig.installCommand).toBe('npm ci');
    expect(vercelConfig.buildCommand).toBe('npm run build:ci');
    expect(vercelConfig.outputDirectory).toBe('dist');
  });
  it('n\'utilise pas la propriété dépréciée "routes"', () => {
    expect(vercelConfig).not.toHaveProperty('routes');
  });
});

describe('vercel.json : Content-Security-Policy', () => {
  it.each([
    ['default-src', ["'none'"]],
    ['connect-src', ["'none'"]],
    ['script-src', ["'self'"]],
    ['style-src', ["'self'"]],
    ['img-src', ["'self'"]],
    ['font-src', ["'self'"]],
    ['object-src', ["'none'"]],
    ['base-uri', ["'none'"]],
    ['form-action', ["'none'"]],
    ['frame-ancestors', ["'none'"]],
    ['require-trusted-types-for', ["'script'"]],
    ['trusted-types', ["'none'"]],
  ])('%s vaut exactement %j', (directive, expected) => {
    expect(csp.get(directive)).toEqual(expected);
  });

  it('n\'autorise aucune source dangereuse', () => {
    const all = [...csp.values()].flat();
    for (const forbidden of ["'unsafe-inline'", "'unsafe-eval'", "'unsafe-hashes'", 'data:', 'blob:', '*', 'http:', 'https:']) {
      expect(all).not.toContain(forbidden);
    }
  });
});

describe('vercel.json : autres en-têtes', () => {
  it.each([
    ['x-content-type-options', 'nosniff'],
    ['referrer-policy', 'no-referrer'],
    ['cross-origin-opener-policy', 'same-origin'],
    ['x-frame-options', 'DENY'],
  ])('%s = %s', (name, value) => {
    expect(headers.get(name)).toBe(value);
  });
  it('HSTS d\'au moins un an, sans preload', () => {
    const hsts = headers.get('strict-transport-security') ?? '';
    const maxAge = Number(/max-age=(\d+)/.exec(hsts)?.[1] ?? 0);
    expect(maxAge).toBeGreaterThanOrEqual(31_536_000);
    expect(hsts).not.toContain('preload');
  });
  it('n\'envoie pas l\'en-tête obsolète X-XSS-Protection', () => {
    expect(headers.has('x-xss-protection')).toBe(false);
  });
});
