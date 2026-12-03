/**
 * Inspection de JSON Web Tokens (RFC 7519) au format compact JWS (RFC 7515)
 * ou JWE (RFC 7516).
 *
 * IMPORTANT : aucune signature n'est vérifiée (la clé n'est pas connue).
 * Un JWT est ENCODÉ, pas chiffré : quiconque possède le jeton lit son payload.
 * Ce module ne fait que décoder et signaler des indices de faiblesse.
 */
import { base64UrlToBytes, utf8Decode } from '../../lib/bytes';
import type { Finding } from '../../lib/findings';
import { err, ok, type Result } from '../../lib/result';

export type TimeClaimName = 'exp' | 'nbf' | 'iat';

export interface TimeClaim {
  readonly name: TimeClaimName;
  /** NumericDate : secondes depuis l'époque Unix (RFC 7519 §2). */
  readonly seconds: number;
}

export type TokenStatus = 'valid' | 'expired' | 'not-yet-valid' | 'no-expiry' | 'unknown';

export interface JwtInspection {
  readonly kind: 'JWS' | 'JWE';
  readonly header: Readonly<Record<string, unknown>>;
  readonly headerJson: string;
  /** Payload JSON formaté, texte brut, ou null (JWE chiffré). */
  readonly payloadText: string | null;
  readonly payload: Readonly<Record<string, unknown>> | null;
  readonly alg: string | null;
  readonly signatureLength: number | null;
  readonly timeClaims: readonly TimeClaim[];
  readonly status: TokenStatus;
  readonly findings: readonly Finding[];
}

/* ------------------------------------------------------------------ */
/* Connaissance des algorithmes (RFC 7518, RFC 8037, RFC 9864)         */
/* ------------------------------------------------------------------ */

/** Taille exacte de la signature en octets pour les algorithmes à taille fixe. */
const FIXED_SIGNATURE_BYTES: Readonly<Record<string, number>> = {
  HS256: 32, HS384: 48, HS512: 64,
  ES256: 64, ES384: 96, ES512: 132,
  EdDSA: 64, Ed25519: 64, Ed448: 114,
};

const RSA_ALGS = new Set(['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512']);
const ASYMMETRIC_OK = new Set(['ES256', 'ES384', 'ES512', 'EdDSA', 'Ed25519', 'Ed448', ...RSA_ALGS]);
const HMAC_ALGS = new Set(['HS256', 'HS384', 'HS512']);

const SENSITIVE_CLAIM = /pass(word|wd)?|pwd|secret|private|credit|card|iban|ssn|api[_-]?key/i;

/* ------------------------------------------------------------------ */
/* Décodage                                                            */
/* ------------------------------------------------------------------ */

function decodeJsonObject(segment: string, label: string): Result<Record<string, unknown>> {
  const bytes = base64UrlToBytes(segment);
  if (!bytes.ok) return err(`${label} : ${bytes.error}`);
  const text = utf8Decode(bytes.value);
  if (!text.ok) return err(`${label} : ${text.error}`);
  let value: unknown;
  try {
    value = JSON.parse(text.value);
  } catch {
    return err(`${label} : JSON invalide`);
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return err(`${label} : un objet JSON est attendu`);
  }
  return ok(value as Record<string, unknown>);
}

/** Retire un éventuel préfixe "Bearer " et les espaces collés par erreur. */
export function normalizeToken(input: string): string {
  return input.trim().replace(/^Bearer\s+/i, '').replace(/\s+/g, '');
}

/* ------------------------------------------------------------------ */
/* Analyse                                                             */
/* ------------------------------------------------------------------ */

function analyzeAlg(alg: unknown, signatureLength: number, findings: Finding[]): string | null {
  if (typeof alg !== 'string' || alg === '') {
    findings.push({ severity: 'danger', title: 'Paramètre "alg" absent ou invalide', detail: 'L\'en-tête JWS doit déclarer son algorithme (RFC 7515 §4.1.1).' });
    return null;
  }
  if (alg.toLowerCase() === 'none') {
    findings.push({
      severity: 'danger',
      title: `Algorithme "${alg}" : jeton non signé`,
      detail: 'N\'importe qui peut forger ce jeton. Le serveur doit refuser "none" quelle que soit sa casse'
        + (alg !== 'none' ? ' : une casse inhabituelle est une tentative de contournement de filtre classique.' : '.'),
    });
    if (signatureLength > 0) {
      findings.push({ severity: 'warning', title: 'Signature présente malgré alg "none"', detail: 'Incohérence typique d\'un jeton manipulé.' });
    }
    return alg;
  }
  if (HMAC_ALGS.has(alg)) {
    findings.push({
      severity: 'info',
      title: `${alg} : signature symétrique (HMAC)`,
      detail: 'Le même secret signe et vérifie. Un secret court ou devinable se casse hors ligne à partir d\'un seul jeton. '
        + 'Le serveur doit imposer l\'algorithme attendu (attaque par confusion RS256 / HS256).',
    });
  } else if (ASYMMETRIC_OK.has(alg)) {
    findings.push({ severity: 'ok', title: `${alg} : algorithme asymétrique reconnu` });
  } else {
    findings.push({ severity: 'warning', title: `Algorithme "${alg}" non standard ou inconnu`, detail: 'Vérifier qu\'il est explicitement attendu par le serveur.' });
  }

  if (signatureLength === 0) {
    findings.push({ severity: 'danger', title: 'Signature vide', detail: `L'en-tête annonce ${alg} mais le troisième segment est vide.` });
    return alg;
  }
  const expected = FIXED_SIGNATURE_BYTES[alg];
  if (expected !== undefined && expected !== signatureLength) {
    findings.push({
      severity: 'warning',
      title: 'Taille de signature incohérente avec l\'algorithme',
      detail: `${alg} produit ${expected} octets, le jeton en contient ${signatureLength} : jeton altéré ou en-tête mensonger.`,
    });
  }
  if (RSA_ALGS.has(alg) && signatureLength < 256) {
    findings.push({
      severity: 'warning',
      title: `Clé RSA de ${signatureLength * 8} bits`,
      detail: 'La signature RSA a la taille du module : une clé inférieure à 2048 bits est considérée comme faible.',
    });
  }
  return alg;
}

function analyzeHeaderParams(header: Readonly<Record<string, unknown>>, findings: Finding[]): void {
  if ('jwk' in header) {
    findings.push({ severity: 'warning', title: 'Clé publique embarquée ("jwk")', detail: 'Le serveur ne doit jamais vérifier un jeton avec une clé fournie par le jeton lui-même (injection de clé, CVE-2018-0114).' });
  }
  for (const param of ['jku', 'x5u'] as const) {
    if (param in header) {
      findings.push({ severity: 'warning', title: `URL de clé distante ("${param}")`, detail: 'Si le serveur suit cette URL sans liste blanche : injection de clé et SSRF.' });
    }
  }
  const kid = header['kid'];
  if (typeof kid === 'string' && /\.\.|[/\\'"`;]|\0|\s(or|union)\s/i.test(kid)) {
    findings.push({ severity: 'warning', title: 'Identifiant de clé ("kid") suspect', detail: 'Caractères typiques d\'une traversée de chemin ou d\'une injection SQL.' });
  }
  if (Array.isArray(header['crit'])) {
    findings.push({ severity: 'info', title: 'En-tête "crit"', detail: 'Le serveur doit rejeter le jeton s\'il ne comprend pas chaque extension listée.' });
  }
}

function readTimeClaims(payload: Readonly<Record<string, unknown>>, findings: Finding[]): TimeClaim[] {
  const claims: TimeClaim[] = [];
  for (const name of ['exp', 'nbf', 'iat'] as const) {
    if (!(name in payload)) continue;
    const value = payload[name];
    if (typeof value !== 'number' || !Number.isFinite(value)) {
      findings.push({ severity: 'warning', title: `"${name}" n'est pas un nombre`, detail: 'Une NumericDate est un nombre de secondes (RFC 7519 §2) ; certaines bibliothèques ignorent alors la vérification.' });
      continue;
    }
    if (value > 1e11) {
      findings.push({ severity: 'warning', title: `"${name}" semble exprimé en millisecondes`, detail: 'Une NumericDate est en secondes : ce jeton expirerait dans des millénaires.' });
    }
    claims.push({ name, seconds: value });
  }
  return claims;
}

function computeStatus(claims: readonly TimeClaim[], now: number, findings: Finding[]): TokenStatus {
  const get = (n: TimeClaimName) => claims.find((c) => c.name === n)?.seconds;
  const exp = get('exp');
  const nbf = get('nbf');
  const iat = get('iat');

  if (iat !== undefined && iat > now + 60) {
    findings.push({ severity: 'warning', title: 'Émis dans le futur ("iat")', detail: 'Horloge du serveur émetteur décalée, ou jeton forgé.' });
  }
  if (exp !== undefined && iat !== undefined && exp - iat > 30 * 86_400) {
    findings.push({ severity: 'info', title: 'Durée de validité supérieure à 30 jours', detail: 'Un jeton volé reste exploitable longtemps : préférer une durée courte et un jeton de rafraîchissement.' });
  }
  if (nbf !== undefined && nbf > now) return 'not-yet-valid';
  if (exp === undefined) {
    findings.push({ severity: 'warning', title: 'Aucune expiration ("exp")', detail: 'Ce jeton reste valide indéfiniment s\'il est volé, sauf révocation côté serveur.' });
    return 'no-expiry';
  }
  return exp <= now ? 'expired' : 'valid';
}

function analyzePayload(payload: Readonly<Record<string, unknown>>, findings: Finding[]): void {
  const sensitive = Object.keys(payload).filter((key) => SENSITIVE_CLAIM.test(key));
  if (sensitive.length > 0) {
    findings.push({
      severity: 'danger',
      title: `Donnée sensible probable dans le payload : ${sensitive.join(', ')}`,
      detail: 'Le payload est simplement encodé en Base64URL : il est lisible par quiconque intercepte le jeton.',
    });
  }
  if (!('aud' in payload)) {
    findings.push({ severity: 'info', title: 'Pas d\'audience ("aud")', detail: 'Sans audience, un jeton émis pour un service peut être rejoué sur un autre partageant la même clé.' });
  }
}

/* ------------------------------------------------------------------ */
/* Point d'entrée                                                      */
/* ------------------------------------------------------------------ */

export function inspectJwt(input: string, nowSeconds: number): Result<JwtInspection> {
  const token = normalizeToken(input);
  if (token === '') return err('Collez un jeton JWT (header.payload.signature).');
  const parts = token.split('.');
  if (parts.length !== 3 && parts.length !== 5) {
    return err(`Format compact invalide : ${parts.length} segment(s) séparés par des points ; 3 attendus (JWS) ou 5 (JWE).`);
  }

  const findings: Finding[] = [];
  if (parts.some((p) => p.includes('='))) {
    findings.push({ severity: 'info', title: 'Padding "=" présent', detail: 'Le Base64URL des JWT s\'écrit sans padding (RFC 7515 §2) : certaines bibliothèques rejetteront ce jeton.' });
  }

  const header = decodeJsonObject(parts[0] ?? '', 'En-tête');
  if (!header.ok) return header;
  const headerJson = JSON.stringify(header.value, null, 2);

  if (parts.length === 5) {
    const alg = typeof header.value['alg'] === 'string' ? header.value['alg'] : null;
    findings.push({ severity: 'info', title: 'JWE : payload chiffré', detail: 'Seul l\'en-tête est lisible ; le contenu nécessite la clé de déchiffrement.' });
    if (alg === 'RSA1_5') {
      findings.push({ severity: 'warning', title: 'RSA1_5 (RSAES-PKCS1-v1_5)', detail: 'Vulnérable aux attaques par oracle de padding (Bleichenbacher) : préférer RSA-OAEP-256 ou ECDH-ES.' });
    }
    if (alg === 'none' || alg === null) {
      findings.push({ severity: 'danger', title: 'Algorithme de gestion de clé absent ou "none"' });
    }
    return ok({
      kind: 'JWE', header: header.value, headerJson, payloadText: null, payload: null, alg,
      signatureLength: null, timeClaims: [], status: 'unknown', findings,
    });
  }

  const signature = base64UrlToBytes(parts[2] ?? '');
  if (!signature.ok) return err(`Signature : ${signature.error}`);

  const payloadBytes = base64UrlToBytes(parts[1] ?? '');
  if (!payloadBytes.ok) return err(`Payload : ${payloadBytes.error}`);
  const payloadUtf8 = utf8Decode(payloadBytes.value);

  let payload: Record<string, unknown> | null = null;
  let payloadText: string;
  if (payloadUtf8.ok) {
    const parsed = decodeJsonObject(parts[1] ?? '', 'Payload');
    payload = parsed.ok ? parsed.value : null;
    payloadText = payload ? JSON.stringify(payload, null, 2) : payloadUtf8.value;
    if (!payload) {
      findings.push({ severity: 'warning', title: 'Payload non JSON', detail: 'Un JWT transporte un ensemble de claims JSON (RFC 7519 §7.2) : ce jeton est un JWS générique.' });
    }
  } else {
    payloadText = '(contenu binaire non affichable)';
    findings.push({ severity: 'warning', title: 'Payload binaire', detail: payloadUtf8.error });
  }

  const alg = analyzeAlg(header.value['alg'], signature.value.length, findings);
  analyzeHeaderParams(header.value, findings);

  let timeClaims: TimeClaim[] = [];
  let status: TokenStatus = 'unknown';
  if (payload) {
    timeClaims = readTimeClaims(payload, findings);
    status = computeStatus(timeClaims, nowSeconds, findings);
    analyzePayload(payload, findings);
  }

  return ok({
    kind: 'JWS', header: header.value, headerJson, payloadText, payload, alg,
    signatureLength: signature.value.length, timeClaims, status, findings,
  });
}
