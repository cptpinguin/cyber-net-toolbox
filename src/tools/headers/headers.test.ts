import { describe, expect, it } from 'vitest';
import vercelConfig from '../../../vercel.json' with { type: 'json' };
import { analyzeHeaders, parseCsp, parseRawHeaders } from './analyzer';
import { generateHeaders, parseOrigins, type GeneratorOptions } from './generator';

const base: GeneratorOptions = { profile: 'static', connectOrigins: '', hstsPreload: false, trustedTypes: false };
const generate = (over: Partial<GeneratorOptions>) => {
  const r = generateHeaders({ ...base, ...over });
  if (!r.ok) throw new Error(r.error);
  return r.value;
};
const header = (out: ReturnType<typeof generate>, key: string) => out.headers.find((h) => h.key === key)?.value;
const analyze = (raw: string) => {
  const parsed = parseRawHeaders(raw);
  if (!parsed.ok) throw new Error(parsed.error);
  return analyzeHeaders(parsed.value);
};
const has = (raw: string, severity: string, pattern: RegExp) =>
  analyze(raw).some((f) => f.severity === severity && pattern.test(`${f.header} ${f.title}`));

describe('générateur : profils', () => {
  it('statique : CSP stricte, sans connect-src', () => {
    const csp = parseCsp(header(generate({}), 'Content-Security-Policy') ?? '');
    expect(csp.get('default-src')).toEqual(["'none'"]);
    expect(csp.get('script-src')).toEqual(["'self'"]);
    expect(csp.has('connect-src')).toBe(false);
    expect(csp.get('frame-ancestors')).toEqual(["'none'"]);
  });
  it('SPA : connect-src avec les origines validées', () => {
    const csp = parseCsp(header(generate({ profile: 'spa', connectOrigins: 'https://api.exemple.fr, wss://ws.exemple.fr:8443' }), 'Content-Security-Policy') ?? '');
    expect(csp.get('connect-src')).toEqual(["'self'", 'https://api.exemple.fr', 'wss://ws.exemple.fr:8443']);
  });
  it('API : CSP minimale, no-store, pas de Permissions-Policy', () => {
    const out = generate({ profile: 'api' });
    expect(header(out, 'Content-Security-Policy')).toContain("default-src 'none'");
    expect(header(out, 'Cache-Control')).toBe('no-store');
    expect(header(out, 'Referrer-Policy')).toBe('no-referrer');
    expect(header(out, 'Permissions-Policy')).toBeUndefined();
  });
  it('preload et Trusted Types sont optionnels et documentés', () => {
    expect(header(generate({}), 'Strict-Transport-Security')).not.toContain('preload');
    const out = generate({ hstsPreload: true, trustedTypes: true });
    expect(header(out, 'Strict-Transport-Security')).toContain('preload');
    expect(header(out, 'Content-Security-Policy')).toContain("require-trusted-types-for 'script'");
    expect(out.notes.join(' ')).toMatch(/hstspreload/);
  });
});

describe('générateur : formats de sortie', () => {
  it('vercel.json valide, sans propriété "routes"', () => {
    const json = JSON.parse(generate({}).vercel);
    expect(json.headers[0].source).toBe('/(.*)');
    expect(json.headers[0].headers).toContainEqual({ key: 'X-Content-Type-Options', value: 'nosniff' });
    expect(json).not.toHaveProperty('routes');
  });
  it('Nginx : add_header ... always, une ligne par en-tête', () => {
    const out = generate({ profile: 'spa' });
    const lines = out.nginx.split('\n').filter((l) => l.startsWith('add_header'));
    expect(lines).toHaveLength(out.headers.length);
    for (const line of lines) expect(line).toMatch(/^add_header [A-Za-z-]+\s+"[^"]+" always;$/);
    expect(out.nginx).toContain('server_tokens off;');
  });
});

describe('générateur : validation des origines (anti-injection Nginx)', () => {
  it.each(['https://api.exemple.fr', 'https://a.b.c.exemple.fr:8443', 'wss://ws.exemple.fr', 'HTTPS://API.EXEMPLE.FR/'])('accepte %j', (o) => {
    expect(parseOrigins(o).ok).toBe(true);
  });
  it.each([
    'http://api.exemple.fr', 'https://*.exemple.fr', '*', 'https://exemple.fr/chemin', "https://a.fr'", 'https://a.fr"; add_header X 1',
    'https://a.fr;', 'javascript:alert(1)', 'https://localhost', 'https://-a.fr', 'https://a.fr:0',
  ])('refuse %j', (o) => expect(parseOrigins(o).ok).toBe(false));
  it('le générateur échoue au lieu de produire une configuration injectée', () => {
    expect(generateHeaders({ ...base, profile: 'spa', connectOrigins: 'https://a.fr"; return 200' }).ok).toBe(false);
  });
});

describe('analyseur : parsing', () => {
  it('lit la sortie de curl -sI', () => {
    const r = parseRawHeaders('HTTP/2 200\r\nserver: nginx\r\ncontent-type: text/html\r\n\r\n');
    expect(r.ok && r.value.statusLine).toBe('HTTP/2 200');
    expect(r.ok && r.value.headers.get('server')).toEqual(['nginx']);
  });
  it('avec curl -sIL, analyse la dernière réponse de la chaîne', () => {
    const raw = 'HTTP/1.1 301 Moved\nLocation: https://x\nServer: old\n\nHTTP/2 200\nserver: new\n';
    const r = parseRawHeaders(raw);
    expect(r.ok && r.value.headers.get('server')).toEqual(['new']);
    expect(r.ok && r.value.responseCount).toBe(2);
  });
  it('accepte des en-têtes sans ligne de statut et regroupe les doublons', () => {
    const r = parseRawHeaders('Set-Cookie: a=1\nSet-Cookie: b=2');
    expect(r.ok && r.value.headers.get('set-cookie')).toEqual(['a=1', 'b=2']);
  });
  it('compte les lignes ignorées', () => {
    const r = parseRawHeaders('Server: x\nligne sans deux-points\n<script>: x');
    expect(r.ok && r.value.ignoredLines).toBe(2);
  });
  it('rejette un texte sans en-tête', () => {
    expect(parseRawHeaders('bonjour').ok).toBe(false);
    expect(parseRawHeaders('').ok).toBe(false);
  });
});

describe('analyseur : constats', () => {
  it('site nu : HSTS et CSP absents sont critiques', () => {
    expect(has('HTTP/1.1 200 OK\nContent-Type: text/html', 'danger', /HSTS absent/)).toBe(true);
    expect(has('HTTP/1.1 200 OK\nContent-Type: text/html', 'danger', /CSP absente/)).toBe(true);
  });
  it.each([
    ["script-src 'self' 'unsafe-inline'", 'danger', /unsafe-inline/],
    ["script-src 'self' 'unsafe-inline' 'nonce-abc'", 'info', /neutralisé/],
    ["script-src 'self' 'unsafe-eval'", 'warning', /unsafe-eval/],
    ['script-src https:', 'danger', /trop large/],
    ["default-src *", 'danger', /trop large/],
    ['script-src http://cdn.exemple.fr', 'warning', /HTTP clair/],
    ["default-src 'self'", 'warning', /object-src/],
    ["default-src 'self'", 'warning', /base-uri/],
    ["img-src 'self'", 'danger', /Ni script-src/],
  ])('CSP %j -> %s', (policy, severity, pattern) => {
    expect(has(`Content-Security-Policy: ${policy}`, severity, pattern)).toBe(true);
  });
  it('CSP Report-Only seule', () => {
    expect(has("Content-Security-Policy-Report-Only: default-src 'none'", 'warning', /Report-Only/)).toBe(true);
  });
  it.each([
    ['Strict-Transport-Security: max-age=0', 'danger', /désactivé/],
    ['Strict-Transport-Security: max-age=3600', 'warning', /court/],
    ['Strict-Transport-Security: max-age=31536000; preload', 'warning', /preload sans/],
    ['Strict-Transport-Security: max-age=63072000; includeSubDomains', 'ok', /HSTS actif/],
  ])('%j', (raw, severity, pattern) => expect(has(raw, severity, pattern)).toBe(true));
  it('divulgation de version et de technologie', () => {
    expect(has('Server: Apache/2.4.41 (Ubuntu)', 'warning', /Version divulguée/)).toBe(true);
    expect(has('Server: nginx', 'warning', /Version divulguée/)).toBe(false);
    expect(has('X-Powered-By: PHP/8.1.2', 'warning', /PHP/)).toBe(true);
  });
  it('CORS dangereux', () => {
    expect(has('Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true', 'danger', /Joker/)).toBe(true);
    expect(has('Access-Control-Allow-Origin: null', 'danger', /null/)).toBe(true);
  });
  it('cookies : attributs manquants, valeur jamais exposée', () => {
    const findings = analyze('Set-Cookie: session=SECRET_TOKEN_123; Path=/; SameSite=None');
    expect(findings.some((f) => f.severity === 'danger' && /SameSite=None sans Secure/.test(f.title))).toBe(true);
    expect(findings.some((f) => f.header === 'Set-Cookie (session)')).toBe(true);
    expect(JSON.stringify(findings)).not.toContain('SECRET_TOKEN_123');
  });
  it('cookie correctement configuré', () => {
    expect(has('Set-Cookie: id=x; Secure; HttpOnly; SameSite=Strict', 'ok', /Secure, HttpOnly/)).toBe(true);
  });
  it('X-XSS-Protection obsolète', () => {
    expect(has('X-XSS-Protection: 1; mode=block', 'info', /obsolète/)).toBe(true);
    expect(has('X-XSS-Protection: 0', 'info', /obsolète/)).toBe(false);
  });
});

describe('validation croisée générateur <-> analyseur', () => {
  const toRaw = (headers: readonly { key: string; value: string }[]) => headers.map((h) => `${h.key}: ${h.value}`).join('\n');

  it.each(['static', 'spa', 'api'] as const)('profil %s : aucune alerte critique ni avertissement', (profile) => {
    const findings = analyze(toRaw(generate({ profile, connectOrigins: 'https://api.exemple.fr' }).headers));
    expect(findings.filter((f) => f.severity === 'danger' || f.severity === 'warning')).toEqual([]);
  });

  it('les en-têtes de notre propre vercel.json passent l\'analyse', () => {
    const own = vercelConfig.headers.find((r) => r.source === '/(.*)')?.headers ?? [];
    const findings = analyze(toRaw(own));
    expect(findings.filter((f) => f.severity === 'danger' || f.severity === 'warning')).toEqual([]);
  });
});
