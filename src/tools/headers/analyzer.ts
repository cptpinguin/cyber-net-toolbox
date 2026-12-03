/**
 * Analyse d'en-têtes de réponse HTTP bruts, tels que produits par
 * `curl -sI https://cible` (ou `curl -sIL` pour suivre les redirections).
 * Aucune requête n'est émise : l'analyse porte uniquement sur le texte collé.
 */
import type { Finding, Severity } from '../../lib/findings';
import { err, ok, type Result } from '../../lib/result';

export interface ParsedResponse {
  readonly statusLine: string | null;
  /** Nom en minuscules -> valeurs (un en-tête peut apparaître plusieurs fois). */
  readonly headers: ReadonlyMap<string, readonly string[]>;
  readonly ignoredLines: number;
  readonly responseCount: number;
}

export interface HeaderFinding extends Finding {
  readonly header: string;
}

const TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const STATUS = /^HTTP\/\d(?:\.\d)?\s+\d{3}/i;

export function parseRawHeaders(input: string): Result<ParsedResponse> {
  const lines = input.split(/\r?\n/);
  // Avec -L, curl affiche chaque réponse de la chaîne de redirections : on analyse la dernière.
  const statusIndexes = lines.flatMap((line, i) => (STATUS.test(line.trim()) ? [i] : []));
  const start = statusIndexes.length > 0 ? statusIndexes[statusIndexes.length - 1]! : -1;
  const statusLine = start >= 0 ? lines[start]!.trim() : null;

  const headers = new Map<string, string[]>();
  let ignoredLines = 0;
  let lastName: string | null = null;
  for (const line of lines.slice(start + 1)) {
    if (line.trim() === '') {
      if (headers.size > 0) break;
      continue;
    }
    if (/^[ \t]/.test(line) && lastName) {
      // Repli obsolète (obs-fold, RFC 9112 §5.2) : continuation de la valeur précédente.
      const values = headers.get(lastName)!;
      values[values.length - 1] += ` ${line.trim()}`;
      continue;
    }
    const colon = line.indexOf(':');
    const name = colon > 0 ? line.slice(0, colon).trim() : '';
    if (!TOKEN.test(name)) {
      ignoredLines += 1;
      continue;
    }
    lastName = name.toLowerCase();
    const values = headers.get(lastName) ?? [];
    values.push(line.slice(colon + 1).trim());
    headers.set(lastName, values);
  }
  if (headers.size === 0) {
    return err('Aucun en-tête reconnu. Collez la sortie de « curl -sI https://votre-site » (lignes « Nom: valeur »).');
  }
  return ok({ statusLine, headers, ignoredLines, responseCount: Math.max(statusIndexes.length, 1) });
}

/* ------------------------------------------------------------------ */
/* CSP                                                                 */
/* ------------------------------------------------------------------ */

export function parseCsp(value: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const part of value.split(';')) {
    const [name, ...sources] = part.trim().split(/\s+/);
    // Une directive dupliquée est ignorée par le navigateur : seule la première compte.
    if (name && !directives.has(name.toLowerCase())) directives.set(name.toLowerCase(), sources);
  }
  return directives;
}

const RISKY_SCRIPT_SOURCES = new Set(['*', 'http:', 'https:', 'data:', 'blob:']);

function analyzeCsp(value: string, out: HeaderFinding[]): void {
  const header = 'Content-Security-Policy';
  const add = (severity: Severity, title: string, detail?: string) =>
    out.push(detail === undefined ? { header, severity, title } : { header, severity, title, detail });
  const csp = parseCsp(value);
  const defaultSrc = csp.get('default-src');
  const scriptSrc = csp.get('script-src') ?? defaultSrc;

  if (!scriptSrc) {
    add('danger', 'Ni script-src ni default-src : les scripts ne sont pas restreints');
  } else {
    const lower = scriptSrc.map((s) => s.toLowerCase());
    const hasNonceOrHash = lower.some((s) => /^'(nonce-|sha(256|384|512)-)/.test(s));
    if (lower.includes("'unsafe-inline'")) {
      if (hasNonceOrHash) {
        add('info', "'unsafe-inline' neutralisé par un nonce ou une empreinte", 'Les navigateurs CSP2+ l\'ignorent ; il ne sert qu\'aux anciens navigateurs.');
      } else {
        add('danger', "'unsafe-inline' dans les scripts", 'Annule l\'essentiel de la protection contre le XSS. Utiliser des nonces ou des empreintes.');
      }
    }
    if (lower.includes("'unsafe-eval'")) add('warning', "'unsafe-eval' autorise l'exécution de chaînes comme du code", 'Concerne eval, le constructeur Function et setTimeout avec une chaîne.');
    const risky = lower.filter((s) => RISKY_SCRIPT_SOURCES.has(s));
    if (risky.length > 0) add('danger', `Source de scripts trop large : ${risky.join(' ')}`, 'Tout domaine (ou toute URL data:) peut fournir du script exécutable.');
    if (lower.some((s) => s.startsWith('http://'))) add('warning', 'Script chargé en HTTP clair', 'Un attaquant sur le réseau peut le remplacer.');
  }

  const objectSrc = csp.get('object-src') ?? defaultSrc;
  if (!objectSrc || !objectSrc.includes("'none'")) {
    add('warning', "object-src n'est pas 'none'", 'Les plugins (<object>, <embed>) restent un vecteur d\'exécution de code.');
  }
  if (!csp.has('base-uri')) {
    add('warning', 'base-uri absent', 'Non couvert par default-src : une balise <base> injectée peut détourner les scripts relatifs.');
  }
  if (!csp.has('frame-ancestors')) {
    add('info', 'frame-ancestors absent', 'Non couvert par default-src : la protection anti-clickjacking repose alors sur X-Frame-Options.');
  }
  if (!csp.has('form-action')) {
    add('info', 'form-action absent', 'Non couvert par default-src : un formulaire injecté peut envoyer des données ailleurs.');
  }
  if (scriptSrc && !out.some((f) => f.header === header && f.severity === 'danger')) {
    add('ok', 'Politique de scripts restrictive');
  }
}

/* ------------------------------------------------------------------ */
/* Analyse globale                                                     */
/* ------------------------------------------------------------------ */

export function analyzeHeaders(parsed: ParsedResponse): HeaderFinding[] {
  const out: HeaderFinding[] = [];
  const get = (name: string) => parsed.headers.get(name);
  const first = (name: string) => get(name)?.[0];
  const add = (header: string, severity: Severity, title: string, detail?: string) =>
    out.push(detail === undefined ? { header, severity, title } : { header, severity, title, detail });

  // --- HSTS ---
  const hsts = first('strict-transport-security');
  if (!hsts) {
    add('Strict-Transport-Security', 'danger', 'HSTS absent', 'Le premier accès en HTTP peut être intercepté et rétrogradé (SSL stripping).');
  } else {
    const maxAge = Number(/max-age\s*=\s*"?(\d+)/i.exec(hsts)?.[1] ?? NaN);
    const subdomains = /includesubdomains/i.test(hsts);
    if (!Number.isFinite(maxAge)) add('Strict-Transport-Security', 'danger', 'max-age manquant ou invalide');
    else if (maxAge === 0) add('Strict-Transport-Security', 'danger', 'max-age=0 : HSTS désactivé');
    else if (maxAge < 15_552_000) add('Strict-Transport-Security', 'warning', `max-age court (${maxAge} s)`, 'Recommandé : au moins 6 mois (15552000), idéalement 1 à 2 ans.');
    else add('Strict-Transport-Security', 'ok', `HSTS actif (${Math.round(maxAge / 86_400)} jours)`);
    if (!subdomains) add('Strict-Transport-Security', 'info', 'includeSubDomains absent', 'Les sous-domaines ne sont pas protégés.');
    if (/preload/i.test(hsts) && !subdomains) add('Strict-Transport-Security', 'warning', 'preload sans includeSubDomains', 'Condition requise pour l\'inscription en liste de préchargement.');
  }

  // --- CSP ---
  const csp = get('content-security-policy');
  if (csp) {
    if (csp.length > 1) add('Content-Security-Policy', 'info', `${csp.length} politiques CSP`, 'Le navigateur applique TOUTES les politiques : une ressource doit les satisfaire chacune.');
    analyzeCsp(csp[0]!, out);
  } else if (get('content-security-policy-report-only')) {
    add('Content-Security-Policy', 'warning', 'CSP en mode Report-Only uniquement', 'Les violations sont signalées mais rien n\'est bloqué.');
  } else {
    add('Content-Security-Policy', 'danger', 'CSP absente', 'Principale défense en profondeur contre le XSS et l\'injection de contenu.');
  }

  // --- Divers en-têtes de durcissement ---
  const xcto = first('x-content-type-options');
  if (xcto?.toLowerCase() === 'nosniff') add('X-Content-Type-Options', 'ok', 'nosniff');
  else add('X-Content-Type-Options', 'warning', xcto ? `Valeur inattendue « ${xcto} »` : 'Absent', 'Sans nosniff, le navigateur peut interpréter un fichier comme du script ou du HTML.');

  const xfo = first('x-frame-options');
  const cspFrame = csp?.[0] ? parseCsp(csp[0]).has('frame-ancestors') : false;
  if (!xfo && !cspFrame) add('X-Frame-Options', 'warning', 'Aucune protection anti-clickjacking', 'Ni X-Frame-Options ni CSP frame-ancestors.');
  else if (xfo) add('X-Frame-Options', 'ok', xfo.toUpperCase());

  const referrer = first('referrer-policy')?.toLowerCase();
  if (!referrer) add('Referrer-Policy', 'info', 'Absent', 'Le navigateur applique strict-origin-when-cross-origin par défaut ; le fixer explicitement reste préférable.');
  else if (referrer.includes('unsafe-url')) add('Referrer-Policy', 'warning', 'unsafe-url', 'L\'URL complète (chemin et paramètres) est transmise à tous les sites, même en HTTP.');
  else if (referrer.includes('no-referrer-when-downgrade')) add('Referrer-Policy', 'info', 'no-referrer-when-downgrade', 'L\'URL complète est transmise aux autres sites HTTPS.');
  else add('Referrer-Policy', 'ok', referrer);

  if (!first('permissions-policy')) add('Permissions-Policy', 'info', 'Absent', 'Restreindre les API sensibles (caméra, micro, géolocalisation) inutilisées.');
  else add('Permissions-Policy', 'ok', 'Présent');

  const xxss = first('x-xss-protection');
  if (xxss && xxss.trim() !== '0') add('X-XSS-Protection', 'info', 'En-tête obsolète', 'Le filtre XSS a été retiré des navigateurs et a lui-même introduit des failles ; supprimer l\'en-tête ou le fixer à 0.');

  // --- Divulgation d'informations ---
  const server = first('server');
  if (server && /\d/.test(server)) add('Server', 'warning', `Version divulguée : ${server}`, 'Facilite la recherche de vulnérabilités connues (server_tokens off sous Nginx, ServerTokens Prod sous Apache).');
  for (const name of ['x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator']) {
    const value = first(name);
    if (value) add(name, 'warning', `Technologie divulguée : ${value}`, 'En-tête inutile au client, à supprimer.');
  }

  // --- CORS ---
  const acao = first('access-control-allow-origin');
  if (acao === '*' && first('access-control-allow-credentials')?.toLowerCase() === 'true') {
    add('Access-Control-Allow-Origin', 'danger', 'Joker "*" avec Allow-Credentials: true', 'Configuration incohérente révélant souvent un reflet d\'origine dangereux côté serveur.');
  } else if (acao === '*') {
    add('Access-Control-Allow-Origin', 'info', 'Ressource lisible par toute origine', 'Acceptable pour des données publiques uniquement.');
  } else if (acao === 'null') {
    add('Access-Control-Allow-Origin', 'danger', 'Origine "null" autorisée', 'Une iframe sandboxée ou un fichier local obtient l\'origine null : n\'importe quel attaquant peut l\'utiliser.');
  }

  // --- Cookies : seuls les NOMS sont affichés, jamais les valeurs (souvent des jetons de session). ---
  for (const cookie of get('set-cookie') ?? []) {
    const [pair, ...attributes] = cookie.split(';').map((s) => s.trim());
    const name = (pair ?? '').split('=')[0] ?? '?';
    const attrs = attributes.map((a) => a.toLowerCase());
    const sameSite = attrs.find((a) => a.startsWith('samesite='))?.split('=')[1];
    const label = `Set-Cookie (${name})`;
    if (!attrs.includes('secure')) add(label, 'warning', 'Attribut Secure absent', 'Le cookie peut transiter en HTTP clair.');
    if (!attrs.includes('httponly')) add(label, 'info', 'Attribut HttpOnly absent', 'Lisible par JavaScript : volable par XSS s\'il s\'agit d\'un cookie de session.');
    if (sameSite === 'none' && !attrs.includes('secure')) add(label, 'danger', 'SameSite=None sans Secure', 'Rejeté par les navigateurs modernes.');
    else if (!sameSite) add(label, 'info', 'Attribut SameSite absent', 'Le navigateur applique Lax par défaut ; l\'expliciter évite les différences d\'implémentation.');
    if (attrs.includes('secure') && attrs.includes('httponly') && sameSite) add(label, 'ok', 'Secure, HttpOnly et SameSite');
  }

  if (!first('cross-origin-opener-policy')) add('Cross-Origin-Opener-Policy', 'info', 'Absent', 'Isole la fenêtre des pages ouvertes en popup (attaques de type XS-Leaks).');

  return out;
}
