/**
 * Générateur d'en-têtes HTTP de sécurité pour Vercel (vercel.json) et Nginx.
 *
 * Les origines saisies par l'utilisateur sont interpolées dans une chaîne
 * Nginx entre guillemets : elles sont validées par liste blanche stricte
 * (schéma + hôte + port), jamais recopiées telles quelles.
 */
import { err, ok, quote, type Result } from '../../lib/result';

export type AppProfile = 'static' | 'spa' | 'api';
export const PROFILES: readonly AppProfile[] = ['static', 'spa', 'api'];

export interface GeneratorOptions {
  readonly profile: AppProfile;
  /** Origines autorisées pour connect-src (SPA), séparées par espaces ou virgules. */
  readonly connectOrigins: string;
  readonly hstsPreload: boolean;
  readonly trustedTypes: boolean;
}

export interface HeaderEntry {
  readonly key: string;
  readonly value: string;
}

export interface GeneratedHeaders {
  readonly headers: readonly HeaderEntry[];
  readonly vercel: string;
  readonly nginx: string;
  readonly notes: readonly string[];
}

const ORIGIN = /^(https|wss):\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?::[1-9][0-9]{0,4})?$/;

export function parseOrigins(input: string): Result<readonly string[]> {
  const items = input.split(/[\s,]+/).filter((s) => s !== '');
  const origins: string[] = [];
  for (const raw of items) {
    const item = raw.toLowerCase().replace(/\/$/, '');
    if (!ORIGIN.test(item)) {
      return err(`Origine refusée ${quote(raw)} : format attendu https://hote.exemple[:port] ou wss://… (pas de chemin, pas de joker, pas de http://)`);
    }
    if (!origins.includes(item)) origins.push(item);
  }
  return ok(origins);
}

function buildCsp(options: GeneratorOptions, origins: readonly string[]): string {
  if (options.profile === 'api') {
    // Une API JSON n'affiche rien : tout est interdit, y compris l'intégration en iframe.
    return "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
  }
  const directives: string[] = [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self'",
    "font-src 'self'",
    "manifest-src 'self'",
  ];
  if (options.profile === 'spa') directives.push(['connect-src', "'self'", ...origins].join(' '));
  directives.push("object-src 'none'", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'");
  if (options.trustedTypes) directives.push("require-trusted-types-for 'script'");
  directives.push('upgrade-insecure-requests');
  return directives.join('; ');
}

export function generateHeaders(options: GeneratorOptions): Result<GeneratedHeaders> {
  if (!PROFILES.includes(options.profile)) return err('Profil inconnu');
  const origins = options.profile === 'spa' ? parseOrigins(options.connectOrigins) : ok([] as readonly string[]);
  if (!origins.ok) return origins;

  const isApi = options.profile === 'api';
  const headers: HeaderEntry[] = [
    { key: 'Content-Security-Policy', value: buildCsp(options, origins.value) },
    { key: 'Strict-Transport-Security', value: `max-age=63072000; includeSubDomains${options.hstsPreload ? '; preload' : ''}` },
    { key: 'X-Content-Type-Options', value: 'nosniff' },
    { key: 'Referrer-Policy', value: isApi ? 'no-referrer' : 'strict-origin-when-cross-origin' },
  ];
  if (isApi) {
    headers.push(
      { key: 'Cache-Control', value: 'no-store' },
      { key: 'Cross-Origin-Resource-Policy', value: 'same-origin' },
    );
  } else {
    headers.push(
      { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()' },
      { key: 'Cross-Origin-Opener-Policy', value: 'same-origin' },
      { key: 'Cross-Origin-Resource-Policy', value: 'same-origin' },
      { key: 'X-Frame-Options', value: 'DENY' },
    );
  }

  const vercel = JSON.stringify({
    $schema: 'https://openapi.vercel.sh/vercel.json',
    headers: [{ source: '/(.*)', headers }],
  }, null, 2);

  const width = Math.max(...headers.map((h) => h.key.length));
  const nginx = [
    '# Bloc server HTTPS uniquement (HSTS est ignoré en HTTP).',
    '# "always" applique l\'en-tête aussi aux réponses d\'erreur (4xx, 5xx).',
    '# Attention : un add_header dans un bloc location REMPLACE tous ceux du bloc server.',
    ...headers.map((h) => `add_header ${h.key.padEnd(width)} "${h.value}" always;`),
    'server_tokens off;  # masque la version de Nginx',
  ].join('\n');

  const notes: string[] = [];
  if (options.hstsPreload) {
    notes.push('HSTS preload : l\'inscription sur hstspreload.org est difficilement réversible et impose HTTPS à TOUS les sous-domaines. Uniquement sur un domaine que vous maîtrisez entièrement.');
  }
  if (options.trustedTypes) {
    notes.push('Trusted Types : toute affectation de chaîne à innerHTML et assimilés sera bloquée ; vérifier la compatibilité du framework et des bibliothèques avant de l\'activer.');
  }
  if (!isApi) {
    notes.push('style-src \'self\' interdit les styles inline : certains frameworks ou bibliothèques injectent des balises <style> et nécessiteront des nonces ou des empreintes.');
    notes.push('Déployer d\'abord en Content-Security-Policy-Report-Only pour repérer les violations sans rien casser.');
  }
  return ok({ headers, vercel, nginx, notes });
}
