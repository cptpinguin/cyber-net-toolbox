/**
 * Conversions d'octets strictes : UTF-8, Base64 (RFC 4648 §4), Base64URL
 * (RFC 4648 §5) et hexadécimal.
 *
 * `atob()` est volontairement permissif (espaces, padding manquant). Pour un
 * outil d'audit, une entrée malformée doit être SIGNALÉE, pas devinée : on
 * valide donc l'alphabet et la longueur avant de déléguer à atob/btoa.
 */
import { err, ok, quote, type Result } from './result';

const encoder = new TextEncoder();

export function utf8Encode(text: string): Uint8Array {
  return encoder.encode(text);
}

/** Décodage UTF-8 strict : échoue sur une séquence invalide au lieu d'insérer U+FFFD. */
export function utf8Decode(bytes: Uint8Array): Result<string> {
  try {
    return ok(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes));
  } catch {
    return err('Les octets décodés ne forment pas du texte UTF-8 valide (contenu binaire).');
  }
}

/* ------------------------------ Base64 ------------------------------ */

const CHUNK = 0x8000;

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  // Par blocs : String.fromCharCode(...grosTableau) dépasserait la pile d'appels.
  for (let i = 0; i < bytes.length; i += CHUNK) {
    binary += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
  }
  return btoa(binary);
}

function decodeValidatedBase64(body: string): Uint8Array {
  const padded = body + '='.repeat((4 - (body.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

function checkBase64Shape(text: string, alphabet: RegExp, label: string): Result<string> {
  if (!alphabet.test(text)) {
    const bad = [...text].find((c) => !alphabet.test(c.replace(/=/, 'A')));
    return err(`${label} invalide : caractère ${quote(bad ?? '?')} hors alphabet`);
  }
  const body = text.replace(/=+$/, '');
  const padding = text.length - body.length;
  if (body.length % 4 === 1) return err(`${label} invalide : longueur incohérente (${body.length} caractères utiles)`);
  if (padding > 0 && text.length % 4 !== 0) return err(`${label} invalide : padding "=" incorrect`);
  return ok(body);
}

/** Base64 standard ; les espaces et retours à la ligne (PEM, MIME) sont ignorés. */
export function base64ToBytes(input: string): Result<Uint8Array> {
  const text = input.replace(/\s+/g, '');
  const body = checkBase64Shape(text, /^[A-Za-z0-9+/]*={0,2}$/, 'Base64');
  return body.ok ? ok(decodeValidatedBase64(body.value)) : body;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Base64URL ; le padding est toléré ici (le JWT le signale séparément). */
export function base64UrlToBytes(input: string): Result<Uint8Array> {
  const text = input.trim();
  const body = checkBase64Shape(text, /^[A-Za-z0-9_-]*={0,2}$/, 'Base64URL');
  if (!body.ok) return body;
  return ok(decodeValidatedBase64(body.value.replace(/-/g, '+').replace(/_/g, '/')));
}

/* ---------------------------- Hexadécimal ---------------------------- */

export function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (const byte of bytes) hex += byte.toString(16).padStart(2, '0');
  return hex;
}

/** Accepte "deadbeef", "DE AD BE EF", "de:ad:be:ef" et le préfixe "0x". */
export function hexToBytes(input: string): Result<Uint8Array> {
  const text = input.trim().replace(/^0x/i, '').replace(/[\s:]/g, '');
  if (!/^[0-9a-fA-F]*$/.test(text)) {
    const bad = [...text].find((c) => !/[0-9a-fA-F]/.test(c));
    return err(`Hexadécimal invalide : caractère ${quote(bad ?? '?')}`);
  }
  if (text.length % 2 !== 0) return err('Hexadécimal invalide : nombre impair de chiffres (un octet = 2 chiffres)');
  const out = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = Number.parseInt(text.slice(i * 2, i * 2 + 2), 16);
  return ok(out);
}
