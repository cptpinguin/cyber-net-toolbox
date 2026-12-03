import { describe, expect, it } from 'vitest';
import {
  base64ToBytes, base64UrlToBytes, bytesToBase64, bytesToBase64Url, bytesToHex, hexToBytes, utf8Decode, utf8Encode,
} from './bytes';

const unwrap = <T>(r: { ok: true; value: T } | { ok: false; error: string }): T => {
  if (!r.ok) throw new Error(r.error);
  return r.value;
};
const text = (bytes: Uint8Array) => unwrap(utf8Decode(bytes));

describe('Base64 : vecteurs RFC 4648 §10', () => {
  it.each([
    ['', ''], ['f', 'Zg=='], ['fo', 'Zm8='], ['foo', 'Zm9v'], ['foob', 'Zm9vYg=='], ['fooba', 'Zm9vYmE='], ['foobar', 'Zm9vYmFy'],
  ])('%j <-> %j', (plain, encoded) => {
    expect(bytesToBase64(utf8Encode(plain))).toBe(encoded);
    expect(text(unwrap(base64ToBytes(encoded)))).toBe(plain);
  });

  it('gère l\'UTF-8 multi-octets (btoa seul échouerait)', () => {
    expect(bytesToBase64(utf8Encode('é€😀'))).toBe('w6nigqzwn5iA');
    expect(text(unwrap(base64ToBytes('w6nigqzwn5iA')))).toBe('é€😀');
  });

  it('accepte le padding absent et les retours à la ligne', () => {
    expect(text(unwrap(base64ToBytes('Zm9vYg')))).toBe('foob');
    expect(text(unwrap(base64ToBytes('Zm9v\nYmFy\r\n')))).toBe('foobar');
  });

  it('traite de gros volumes sans dépasser la pile', () => {
    const big = new Uint8Array(1_000_000).fill(65);
    expect(unwrap(base64ToBytes(bytesToBase64(big)))).toEqual(big);
  });

  it.each(['Zm9v!', 'Zm9vY', 'Zm=9v', 'Zm9vYg=', 'Zm9v====', 'Zm9v-_'])('rejette %j', (input) => {
    expect(base64ToBytes(input).ok).toBe(false);
  });
});

describe('Base64URL', () => {
  it('utilise - et _ sans padding', () => {
    const bytes = new Uint8Array([0xfb, 0xff, 0xbf]);
    expect(bytesToBase64(bytes)).toBe('+/+/');
    expect(bytesToBase64Url(bytes)).toBe('-_-_');
    expect(unwrap(base64UrlToBytes('-_-_'))).toEqual(bytes);
  });
  it('tolère le padding', () => {
    expect(text(unwrap(base64UrlToBytes('Zg==')))).toBe('f');
  });
  it.each(['+/+/', 'ab$c', 'a'])('rejette %j', (input) => expect(base64UrlToBytes(input).ok).toBe(false));
});

describe('hexadécimal', () => {
  it('encode en minuscules', () => expect(bytesToHex(new Uint8Array([0, 15, 255]))).toBe('000fff'));
  it.each(['deadbeef', 'DE AD BE EF', 'de:ad:be:ef', '0xDEADBEEF'])('décode %j', (input) => {
    expect(unwrap(hexToBytes(input))).toEqual(new Uint8Array([0xde, 0xad, 0xbe, 0xef]));
  });
  it.each(['abc', 'zz', '0x1g'])('rejette %j', (input) => expect(hexToBytes(input).ok).toBe(false));
});

describe('UTF-8 strict', () => {
  it('signale un contenu binaire au lieu d\'insérer U+FFFD', () => {
    expect(utf8Decode(new Uint8Array([0xff, 0xfe, 0x00])).ok).toBe(false);
  });
});
