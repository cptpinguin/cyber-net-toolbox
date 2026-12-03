/**
 * Encodages réversibles et empreintes cryptographiques (Web Crypto API).
 * Rappel : un encodage n'est PAS un chiffrement. Base64 ne protège rien.
 */
import {
  base64ToBytes, base64UrlToBytes, bytesToBase64, bytesToBase64Url, bytesToHex, hexToBytes, utf8Decode, utf8Encode,
} from '../../lib/bytes';
import { err, ok, type Result } from '../../lib/result';

export type EncodingFormat = 'base64' | 'base64url' | 'url' | 'hex';
export const ENCODING_FORMATS: readonly EncodingFormat[] = ['base64', 'base64url', 'url', 'hex'];

export type HashAlgorithm = 'SHA-256' | 'SHA-384' | 'SHA-512';
export const HASH_ALGORITHMS: readonly HashAlgorithm[] = ['SHA-256', 'SHA-384', 'SHA-512'];

/** subtle.digest n'est pas incrémental : le fichier entier est chargé en mémoire. */
export const MAX_FILE_BYTES = 512 * 1024 * 1024;

export function encodeText(text: string, format: EncodingFormat): Result<string> {
  switch (format) {
    case 'base64':
      return ok(bytesToBase64(utf8Encode(text)));
    case 'base64url':
      return ok(bytesToBase64Url(utf8Encode(text)));
    case 'hex':
      return ok(bytesToHex(utf8Encode(text)));
    case 'url':
      try {
        return ok(encodeURIComponent(text));
      } catch {
        // Une demi-paire de substitution UTF-16 isolée n'est pas encodable.
        return err('Texte non encodable en URL : caractère Unicode invalide (substitut isolé).');
      }
  }
}

export interface DecodedValue {
  /** Texte UTF-8, ou null si les octets ne forment pas du texte valide. */
  readonly text: string | null;
  /** Représentation hexadécimale, toujours disponible pour les contenus binaires. */
  readonly hex: string;
  readonly byteLength: number;
}

export function decodeText(input: string, format: EncodingFormat): Result<DecodedValue> {
  if (format === 'url') {
    try {
      // "+" n'est un espace qu'en application/x-www-form-urlencoded, pas dans un URI.
      const text = decodeURIComponent(input);
      const bytes = utf8Encode(text);
      return ok({ text, hex: bytesToHex(bytes), byteLength: bytes.length });
    } catch {
      return err('Encodage URL invalide : séquence %XX malformée ou octets UTF-8 incorrects.');
    }
  }
  const bytes = format === 'base64' ? base64ToBytes(input) : format === 'base64url' ? base64UrlToBytes(input) : hexToBytes(input);
  if (!bytes.ok) return bytes;
  const text = utf8Decode(bytes.value);
  return ok({ text: text.ok ? text.value : null, hex: bytesToHex(bytes.value), byteLength: bytes.value.length });
}

export async function digestHex(algorithm: HashAlgorithm, data: Uint8Array | ArrayBuffer): Promise<string> {
  const buffer = await crypto.subtle.digest(algorithm, data as BufferSource);
  return bytesToHex(new Uint8Array(buffer));
}

export async function digestAll(data: Uint8Array | ArrayBuffer): Promise<Record<HashAlgorithm, string>> {
  const [a, b, c] = await Promise.all(HASH_ALGORITHMS.map((alg) => digestHex(alg, data)));
  return { 'SHA-256': a!, 'SHA-384': b!, 'SHA-512': c! };
}

/** Normalise une empreinte collée (sha256sum, certutil, majuscules, espaces). */
export function normalizeDigest(input: string): string {
  // "sha256sum" produit "<empreinte>  <nom du fichier>" : on ne garde que le premier mot.
  const first = input.trim().split(/\s+/)[0] ?? '';
  return first.replace(/:/g, '').toLowerCase();
}

/** Identifie l'algorithme d'une empreinte attendue d'après sa longueur. */
export function matchDigest(expected: string, digests: Readonly<Record<HashAlgorithm, string>>): HashAlgorithm | null | 'invalid' {
  const normalized = normalizeDigest(expected);
  if (normalized === '') return null;
  if (!/^[0-9a-f]+$/.test(normalized)) return 'invalid';
  return HASH_ALGORITHMS.find((alg) => digests[alg] === normalized) ?? null;
}
